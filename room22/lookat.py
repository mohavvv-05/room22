"""Looks at an uploaded program without ever starting it.

Only the first bytes are read, as plain numbers: for which processor it is
made, whether it is packed, and which version of the C library it needs.
With that we can give the same answer a real server would give.
"""
import hashlib
import re

MACHINES = {2: 'sparc', 3: 'x86', 4: 'm68k', 8: 'mips', 20: 'ppc', 21: 'ppc64', 22: 's390', 40: 'arm', 42: 'sh4', 43: 'sparc64', 50: 'ia64', 62: 'x86-64', 93: 'arc', 183: 'arm64', 243: 'riscv'}
HEAD = 256 * 1024                    # bytes we look at


def describe(head):
    """Facts about a file from its first bytes."""
    if head[:4] == b'\x7fELF' and len(head) >= 20:
        order = 'little' if head[5:6] == b'\x01' else 'big'
        arch = MACHINES.get(int.from_bytes(head[18:20], order), 'unknown')
        need = max((tuple(int(x) for x in v.split(b'.')[:2]) for v in re.findall(rb'GLIBC_(2\.\d{1,2})', head)), default=None)
        return {'kind': 'program', 'elf': True, 'arch': arch, 'bits': 64 if head[4:5] == b'\x02' else 32, 'order': order,
                'static': b'/ld-' not in head[:4096] and b'ld-linux' not in head, 'packed': b'UPX!' in head, 'go': b'Go build' in head, 'needs': list(need) if need else None}
    for start, kind in ((b'#!', 'script'), (b'\x1f\x8b', 'gzip archive'), (b'PK\x03\x04', 'zip archive'), (b'BZh', 'bzip2 archive'), (b'\xfd7zXZ', 'xz archive'), (b'MZ', 'Windows program'),
                        (b'%PDF', 'pdf'), (b'\x89PNG', 'picture'), (b'\xff\xd8\xff', 'picture'), (b'ssh-', 'ssh key'), (b'-----BEGIN', 'key')):
        if head.startswith(start):
            return {'kind': kind}
    if head[257:262] == b'ustar':
        return {'kind': 'tar archive'}
    return {'kind': 'text' if head and b'\0' not in head[:2048] else 'empty file' if not head else 'data'}


class Sums:
    """Counts and hashes a file while it arrives, piece by piece."""

    def __init__(self):
        self.size, self.head = 0, b''
        self.md5, self.sha1, self.sha256 = (hashlib.new(n, usedforsecurity=False) for n in ('md5', 'sha1', 'sha256'))

    def add(self, data):
        self.size += len(data)
        if len(self.head) < HEAD:
            self.head += data[:HEAD - len(self.head)]
        for h in (self.md5, self.sha1, self.sha256):
            h.update(data)

    def facts(self):
        return {'size': self.size, 'md5': self.md5.hexdigest(), 'sha1': self.sha1.hexdigest(), 'sha256': self.sha256.hexdigest(), **describe(self.head)}


def can_run(node, name, system, shell='bash'):
    """The error a real server would print, or None when it would start."""
    facts, wrong_kind = node.sums or {}, '%s: %s: cannot execute binary file: Exec format error\n' % (shell, name)
    if not facts and node.tag != 'elf' and isinstance(node.data, str):       # built here, with echo or printf
        facts = describe(node.data[:4096].encode('utf-8', 'surrogateescape'))
        facts = facts if facts['kind'] == 'program' else {}
    if not facts:                        # a fake download: only the name can tell
        odd = re.search(r'arm|aarch|mips|mpsl|ppc|powerpc|sh4|m68k|spc|sparc|arc\b|riscv', name.rsplit('/', 1)[-1], re.I)
        return wrong_kind if odd else None
    if facts.get('arch') not in ('x86-64', 'x86'):
        return wrong_kind
    if facts['arch'] == 'x86' and not facts['static']:
        return '%s: %s: No such file or directory\n' % (shell, name)        # the 32-bit loader is missing
    if system.glibc is None and not facts['static']:                          # a small device has another C library
        return '%s: %s: not found\n' % (shell, name)
    need = facts.get('needs')
    if need and not facts['static'] and tuple(need) > system.glibc:
        return "%s: /lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_%d.%d' not found (required by %s)\n" % (name, *need, name)
    return None


def words(facts, dynamic='dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2'):
    """What "file" would say."""
    if facts.get('elf'):
        return 'ELF %d-bit %s executable, %s, version 1 (SYSV), %s, stripped' % (facts['bits'], 'LSB' if facts['order'] == 'little' else 'MSB', {'x86': 'Intel 80386', 'arm64': 'ARM aarch64', 'arm': 'ARM, EABI5', 'mips': 'MIPS, MIPS-I'}.get(facts['arch'], facts['arch']), 'statically linked' if facts['static'] else dynamic)
    return {'script': 'Bourne-Again shell script, ASCII text executable', 'gzip archive': 'gzip compressed data, from Unix', 'zip archive': 'Zip archive data, at least v2.0 to extract', 'text': 'ASCII text', 'tar archive': 'POSIX tar archive (GNU)',
            'empty file': 'empty', 'pdf': 'PDF document, version 1.7', 'picture': 'JPEG image data', 'Windows program': 'PE32+ executable (console) x86-64, for MS Windows', 'key': 'PEM RSA private key', 'ssh key': 'OpenSSH ED25519 public key'}.get(facts.get('kind'), 'data')
