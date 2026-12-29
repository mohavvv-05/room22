"""Compares the processor of tiny.py with the real one of this computer.

It writes thousands of random instructions (only sums and copies, all our
own), lets the real processor work through them, and then ours. Every
register and every flag must be the same. It needs "as" and "ld".
"""
import os
import random
import shutil
import subprocess
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from helper import sit                                       # noqa: E402
from room22 import tiny                                      # noqa: E402
from room22.shell import In, IO, Pipe                        # noqa: E402

CAN = os.uname().machine == 'x86_64' and all(map(shutil.which, ('as', 'ld')))
ALL, SUM, NONE = 0x8c5, 0x801, 0                             # the flags that an instruction defines: all of them, or only carry and overflow
W = {8: ['rax', 'rbx', 'rcx', 'rdx', 'rsi', 'rdi', 'r8', 'r13'], 4: ['eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'r8d', 'r13d'], 2: ['ax', 'bx', 'cx', 'dx', 'si', 'di', 'r8w', 'r13w'], 1: ['al', 'bl', 'cl', 'dl', 'sil', 'dil', 'r8b', 'r13b']}
NAME = {8: 'qword', 4: 'dword', 2: 'word', 1: 'byte'}


def one(r, wide):
    """(an instruction, the flags to compare)"""
    n = r.choice([8, 4, 2, 1] if wide else [4, 4, 2, 1])
    regs = W[n] if wide else W[n][:4] if n == 1 else W[n][:6]
    a, b = r.choice(regs), r.choice(regs)
    if n == 1 and r.random() < .2:
        a, b = r.choice(['ah', 'bh', 'ch', 'dh', 'al']), r.choice(['ah', 'bl', 'dh', 'cl'])
    m = '%s ptr [%s]' % (NAME[n], r.choice(['buf', 'buf+8'] + (['r14', 'r14+8', 'r14+r15*4', 'r14+r15*8-16', 'rip+buf'] if wide else ['ebp', 'ebp+8', 'buf+ebp-buf'])))
    if wide and a in ('ah', 'bh', 'ch', 'dh') or b in ('ah', 'dh'):
        m = 'byte ptr [buf+%d]' % r.choice([0, 8])                  # these four cannot stand next to r14
    x, y = r.choice([(a, b), (a, m), (m, b)])
    i = r.choice([0, 1, -1, 5, 127, -128, r.randrange(-1 << 7, 1 << 7)] + ([r.randrange(-1 << 31, 1 << 31)] if n >= 4 else [r.randrange(-1 << 15, 1 << 15)] if n == 2 else []))
    d, k = r.choice([a, m]), r.randrange(17)
    cc = r.choice('o no b ae e ne be a s ns p np l ge le g'.split())
    big = n if n > 1 else 4
    c, e = r.choice(W[big][:4]), r.choice(W[big][:4])
    if k < 5:
        return '%s %s, %s' % (r.choice('add or adc sbb and sub xor cmp'.split()), *r.choice([(x, y), (d, i)])), ALL
    if k == 5:
        return '%s %s' % (r.choice(['inc', 'dec', 'neg']), d), ALL
    if k == 6:
        return r.choice(['not %s' % d, 'mov %s, %s' % (x, y), 'xchg %s, %s' % (a, d), 'mov %s, %d' % (d, i)]), ALL
    if k == 7:
        by = r.randrange(1, 8 * n)
        return '%s %s, %d' % (r.choice(['shl', 'shr', 'sar']), d, by), ALL if by == 1 else ALL & ~0x800
    if k == 8:
        by = r.randrange(1, 8 * n)
        return '%s %s, %d' % (r.choice(['rol', 'ror', 'rcl', 'rcr']), d, by), ALL if by == 1 else ALL & ~0x800
    if k == 9:
        return '%s %s, cl' % (r.choice(['shl', 'shr', 'sar']), d), None              # flags: only when cl is small, see below
    if k == 10:
        return '%s %s' % (r.choice(['mul', 'imul']), d), SUM
    if k == 11:
        return r.choice(['imul %s, %s' % (c, e), 'imul %s, %s, %d' % (c, e, r.randrange(-128, 128)), 'imul %s, %s, %d' % (c, e, r.randrange(-30000, 30000))]), SUM
    if k == 12:
        return '%s %s' % (r.choice(['div', 'idiv']), a if a not in ('ah', 'dh', 'al', 'ax', 'eax', 'rax', 'dl', 'dx', 'edx', 'rdx') else 'bl' if n == 1 else W[n][1]), 'div'
    if k == 13:
        return r.choice(['set%s %s' % (cc, r.choice(W[1][:4])), 'cmov%s %s, %s' % (cc, c, e), 'bswap %s' % r.choice(W[8 if wide and n == 8 else 4][:4]), 'cbw', 'cwde', 'cdq', 'cwd'] + (['cdqe', 'cqo'] if wide else [])), ALL
    if k == 14:
        s = r.choice([1, 2])
        big = max(big, 4)
        return '%s %s, %s' % (r.choice(['movzx', 'movsx']), r.choice(W[big][:4]), r.choice([W[s][1], '%s ptr [buf+3]' % NAME[s]])), ALL
    if k == 15:
        return r.choice(['test %s, %s' % (d, b), 'test %s, %d' % (d, i), 'lea %s, [%s+%s*4+17]' % (c, W[8 if wide else 4][1], W[8 if wide else 4][2]), 'xadd %s, %s' % (d, b), 'cmpxchg %s, %s' % (d, b)]), ALL
    return r.choice([('%s %s, %d' % (r.choice(['bt', 'bts', 'btr', 'btc']), c, r.randrange(8 * big)), 1), ('%s %s, %s' % (r.choice(['bsf', 'bsr']), c, W[big][1]), 0x40), ('cmc', ALL), ('stc', ALL), ('clc', ALL)])


def program(seed, many, wide):
    """The source, and which flags of each test count."""
    r, w = random.Random(seed), 8 if wide else 4
    regs = W[w] if wide else W[4][:6]
    lines = ['.intel_syntax noprefix', '.globl _start', '.text', '_start:']
    pick = lambda: r.choice([0, 1, (1 << 8 * w) - 1, 1 << 8 * w - 1, r.getrandbits(8 * w), r.getrandbits(8), r.getrandbits(32) & (1 << 8 * w) - 1])
    if wide:
        lines += ['lea r14, [rip+buf]', 'mov r15, 2', 'lea r12, [rip+out]']
    else:
        lines += ['mov ebp, offset buf']
    keep = []
    for t in range(many):
        text, mask = one(r, wide)
        values = [pick() for _ in regs]
        if mask == 'div':                                    # it must not divide by zero, or too much
            values[0], values[3], values[1], values[2], values[4], values[5] = r.getrandbits(7), 0, *(r.getrandbits(8 * w - 2) | 0x4040414141414141 & (1 << 8 * w - 1) - 1 for _ in range(4))
            values[6:] = [r.getrandbits(62) | 0x4040414141414141 for _ in values[6:]]
            mask = NONE
        if mask is None:
            values[2] = values[2] & ~0xff | r.choice([0, 1, 3, 7])
            mask = ALL & ~0x800
        carry = r.choice([2, 0x2 | 1, 0x8d7])
        lines += ['mov %s, %d' % x for x in zip(regs, values)]
        big = [r.getrandbits(32) for _ in range(4)]
        lines += ['mov dword ptr [%s+%d], %d' % (base_of(wide), 4 * i, v) for i, v in enumerate(big)]
        lines += ['push %d' % carry, 'popf' + ('q' if wide else 'd'), text, 'pushf' + ('q' if wide else 'd')]
        if wide:
            lines += ['mov [r12+%d], %s' % (8 * i, x) for i, x in enumerate(regs)] + ['pop rax', 'mov [r12+64], rax', 'mov rax, [r14]', 'mov [r12+72], rax', 'mov rax, [r14+8]', 'mov [r12+80], rax', 'add r12, 88']
        else:
            lines += ['mov [out+%d], %s' % (44 * t + 4 * i, x) for i, x in enumerate(regs)] + ['pop eax', 'mov [out+%d], eax' % (44 * t + 24)] + [x for i in range(4) for x in ('mov eax, [buf+%d]' % (4 * i), 'mov [out+%d], eax' % (44 * t + 28 + 4 * i))]
        keep.append((text, mask))
    size = 88 if wide else 44
    if wide:
        lines += ['mov eax, 1', 'mov edi, 1', 'lea rsi, [rip+out]', 'mov edx, %d' % (size * many), 'syscall', 'mov eax, 60', 'mov edi, 7', 'syscall']
    else:
        lines += ['mov eax, 4', 'mov ebx, 1', 'mov ecx, offset out', 'mov edx, %d' % (size * many), 'int 0x80', 'mov eax, 1', 'mov ebx, 7', 'int 0x80']
    return '\n'.join(lines + ['.bss', '.balign 16', 'buf: .skip 64', 'out: .skip %d' % (size * many)]) + '\n', keep, size


def base_of(wide):
    return 'r14' if wide else 'ebp'


def build(source, wide, folder, name='t'):
    path = os.path.join(folder, name)
    with open(path + '.s', 'w') as f:
        f.write(source)
    subprocess.run(['as', '--64' if wide else '--32', '-o', path + '.o', path + '.s'], check=True, capture_output=True, text=True)
    subprocess.run(['ld', '-m', 'elf_x86_64' if wide else 'elf_i386', '-s', '-o', path, path + '.o'], check=True, capture_output=True, text=True)
    return path


def ours(raw, args=('./t',), stdin='', role='files', most=10**7, seconds=60):
    """(what it prints, how it ends)"""
    sh, out = sit(role), Pipe(1 << 30)
    before, tiny.SAID, tiny.SPACE, tiny.STEPS, tiny.TIME = (tiny.SAID, tiny.SPACE, tiny.STEPS, tiny.TIME), 1 << 22, 1 << 24, most, seconds
    try:
        cpu = tiny.ready(sh, IO(In(stdin), out, out), '/tmp/t', raw, list(args))
        end = tiny.live(cpu, most)
    finally:
        tiny.SAID, tiny.SPACE, tiny.STEPS, tiny.TIME = before
    return out.text().encode('utf-8', 'surrogateescape'), end, cpu


def compare(seed, many, wide):
    """A list of the differences."""
    source, keep, size = program(seed, many, wide)
    with tempfile.TemporaryDirectory(prefix='room22-cpu-') as folder:
        path = build(source, wide, folder)
        real = subprocess.run([path], capture_output=True)
        with open(path, 'rb') as f:
            mine, end, cpu = ours(f.read())
    if real.returncode != 7:
        return ['the real one ended with %d' % real.returncode]
    if (end.how, end.what) != ('exit', 7):
        return ['ours ended with %s %s %s after %r' % (end.how, end.what, cpu.system.unknown, keep[len(mine) // size - 1 if mine else 0])]
    w, bad = size // 11, []
    for t, (text, mask) in enumerate(keep):
        a, b = ([int.from_bytes(x[t * size + i:t * size + i + w], 'little') for i in range(0, size, w)] for x in (real.stdout, mine))
        f = 8 if wide else 6
        a[f], b[f] = a[f] & mask, b[f] & mask
        if a != b:
            bad.append('%s: %s' % (text, ', '.join('%d: %x not %x' % (i, y, x) for i, (x, y) in enumerate(zip(a, b)) if x != y)))
    return bad


if __name__ == '__main__':
    seed, wide = int(sys.argv[1]), sys.argv[2] == '64'
    found = compare(seed, int(sys.argv[3]), wide)
    print(sys.argv[2], len(found), 'different')
    print('\n'.join(found[:25]))
