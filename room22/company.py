"""The fake company: Borealine Freight.

It does not exist. The people, machines, files and passwords are invented.
A random seed, made once by "room22 init", picks the names and numbers, so
two installations never look the same. That matters, because attackers
recognise honeypots by their default values.

The company has six machines on one internal network. A visitor enters
one of them (the "front") and can find the way to the others.
"""
import base64
import hashlib
import hmac
import random
import re

NAME = 'Borealine Freight'
DOMAIN = 'borealine.internal'
ROLES = ('files', 'web', 'db', 'corp', 'build', 'gpu')
LETTERS = 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'
PEOPLE = ['petra', 'sami', 'elise', 'tomas', 'greta', 'hugo', 'noor', 'viktor', 'lina']
DAY = 86400

CPUS = [
    ('Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz', 'GenuineIntel', 6, 79, 1, '2394.454', '35840 KB'),
    ('Intel(R) Xeon(R) Silver 4214 CPU @ 2.20GHz', 'GenuineIntel', 6, 85, 7, '2194.843', '16896 KB'),
    ('Intel(R) Xeon(R) Gold 6130 CPU @ 2.10GHz', 'GenuineIntel', 6, 85, 4, '2095.078', '22528 KB'),
]

# A password in a fake file is written as @@name@@@@@@. Each visitor reads a
# different word there, made from their address. If that word ever comes back
# from another address, we know who passed it on.
MARK = re.compile(r'@@[a-z][a-z@]{11}')
LONG = 14


def mark(name):
    return '@@' + name + '@' * (LONG - 2 - len(name))


# Who can enter which machine with what they found.
#   (machine, user): name of the marked password
PASSWORDS = {('build', 'deploy'): 'deploy', ('web', 'deploy'): 'deploy', ('corp', 'deploy'): 'deploy', ('db', 'deploy'): 'deploy',
             ('files', 'deploy'): 'deploy', ('files', 'backup'): 'db', ('gpu', 'deploy'): 'deploy'}
#   (from machine, key file): {(machine, user), ...}
KEYS = {('files', '/root/.ssh/id_ed25519'): {('build', 'deploy'), ('db', 'root')},
        ('build', '/home/deploy/.ssh/id_rsa'): {('web', 'deploy'), ('corp', 'deploy'), ('gpu', 'deploy')},
        ('gpu', '/root/.ssh/id_ed25519'): {('build', 'deploy'), ('db', 'root')},
        ('web', '/home/deploy/.ssh/id_ed25519'): {('files', 'deploy')}}


class Company:
    def __init__(self, seed, boot, commands=(), front='files', public=None, owner=None, host_keys=()):
        self.seed, self.boot, self.commands, self.front = seed, boot, commands, front
        self.public, self.owner = public, owner        # what "curl ifconfig.me" and "ipinfo.io/org" say
        self.host_keys = list(host_keys)
        r = random.Random('world:' + seed)
        first = '%s-%02d' % (r.choice(['backup', 'files', 'store', 'depot', 'archive']), r.randint(2, 9))
        two = r.sample(PEOPLE, 2)
        self.net = '10.%d.%d.' % (r.randint(20, 90), r.randint(1, 60))
        files_ip, db_ip = self.net + str(r.randint(11, 99)), self.net + str(r.randint(100, 180))
        mac = '52:54:00:%02x:%02x:%02x' % tuple(r.randint(0, 255) for _ in range(3))
        cpu, cores = r.choice(CPUS), r.choice([4, 8])
        mem = r.choice([16, 32]) * 1024 * 1024 - r.randint(300000, 500000)
        disk = r.choice([200, 400, 500])
        uuid = '%08x-%04x-4%03x-a%03x-%012x' % (r.getrandbits(32), r.getrandbits(16), r.getrandbits(12), r.getrandbits(12), r.getrandbits(48))
        more = random.Random('company:' + seed)
        self.people = two + more.sample([p for p in PEOPLE if p not in two], 3)
        self.facts = {'files': dict(host=first, ip=files_ip, mac=mac, cpu=cpu, cores=cores, mem_kb=mem, disk_gb=disk, uuid=uuid, boot=boot)}
        for role, host, ip, cores, gb in (('web', 'web-01', self.net + '5', 4, 8), ('db', 'db-01', db_ip, 8, 64), ('corp', 'corp-01', self.net + '3', 4, 16),
                                          ('build', 'build-%02d' % more.randint(1, 4), self.net + str(more.randint(181, 240)), 8, 32)):
            self.facts[role] = dict(
                host=host, ip=ip, mac='52:54:00:%02x:%02x:%02x' % tuple(more.randint(0, 255) for _ in range(3)), cpu=cpu, cores=cores,
                mem_kb=gb * 1024 * 1024 - more.randint(200000, 400000), disk_gb=more.choice([100, 250, 600]),
                uuid='%08x-%04x-4%03x-a%03x-%012x' % (more.getrandbits(32), more.getrandbits(16), more.getrandbits(12), more.getrandbits(12), more.getrandbits(48)),
                boot=int(boot + more.randint(-40, 30) * DAY + more.randint(0, DAY)))
        r = random.Random('card:' + seed)                    # its own numbers, so the other five stay the same
        self.facts['gpu'] = dict(
            host='vision-01', ip=self.net + str(r.randint(241, 250)), mac='52:54:00:%02x:%02x:%02x' % tuple(r.randint(0, 255) for _ in range(3)), cpu=cpu, cores=16,
            mem_kb=64 * 1024 * 1024 - r.randint(300000, 500000), disk_gb=1000,
            uuid='%08x-%04x-4%03x-a%03x-%012x' % (r.getrandbits(32), r.getrandbits(16), r.getrandbits(12), r.getrandbits(12), r.getrandbits(48)), boot=int(boot + r.randint(20, 60) * DAY + r.randint(0, DAY)))
        self.machines, self.handed = {}, {}

    def machine(self, role):
        """Machines are built the first time somebody goes there."""
        if role not in self.machines:
            from .router import Router
            from .world import World
            self.machines[role] = World(self, role) if role != 'router' else Router(self)
        return self.machines[role]

    def fresh(self):
        self.machines.clear()

    def role_of(self, name):
        """Which machine is "db-01", "db-01.borealine.internal" or 10.1.2.3?"""
        name = name.lower().rstrip('.')
        for role, f in self.facts.items():
            if name in (f['host'], f['host'] + '.' + DOMAIN, f['ip']) or role == 'web' and name in ('portal', 'portal.' + DOMAIN):
                return role
        return None

    # --- marked passwords ------------------------------------------------
    def secret(self, name, ip):
        raw = hmac.new(self.seed.encode(), ('%s for %s' % (name, ip)).encode(), hashlib.sha256).digest()
        return ''.join(LETTERS[b % len(LETTERS)] for b in raw[:LONG])

    def reveal(self, text, ip):
        """Replace the marks by this visitor's own passwords."""
        if '@@' not in text:
            return text, set()
        seen = set()

        def one(m):
            name = m[0].strip('@')
            word = self.secret(name, ip)
            seen.add(name)
            if word not in self.handed:
                if len(self.handed) > 5000:
                    self.handed.clear()
                self.handed[word] = (name, ip)
            return word
        return MARK.sub(one, text), seen

    def came_from(self, password):
        """(name, address) of the visitor who was shown this password, or None."""
        return self.handed.get(password)

    def password_opens(self, role, user, password, ip):
        name = PASSWORDS.get((role, user))
        if not name:
            return False
        shown = self.handed.get(password)
        return password == self.secret(name, ip) or shown is not None and shown[0] == name

    # --- keys that look real but open nothing --------------------------------
    def public_key(self, label, note):
        raw = hashlib.sha256(('%s:%s' % (self.seed, label)).encode()).digest()
        blob = b'\0\0\0\x0bssh-ed25519\0\0\0\x20' + raw
        return 'ssh-ed25519 %s %s' % (base64.b64encode(blob).decode(), note)

    def private_key(self, label, note):
        def s(b):
            return len(b).to_bytes(4, 'big') + b
        pub = hashlib.sha256(('%s:%s' % (self.seed, label)).encode()).digest()
        sec = hashlib.sha256(('%s:%s:secret' % (self.seed, label)).encode()).digest()
        check = hashlib.md5(sec, usedforsecurity=False).digest()[:4]
        inner = check * 2 + s(b'ssh-ed25519') + s(pub) + s(sec + pub) + s(note.encode())
        inner += bytes(range(1, 1 + -len(inner) % 8))
        blob = b'openssh-key-v1\0' + s(b'none') + s(b'none') + s(b'') + b'\0\0\0\x01' + s(s(b'ssh-ed25519') + s(pub)) + s(inner)
        text = base64.b64encode(blob).decode()
        return '-----BEGIN OPENSSH PRIVATE KEY-----\n' + ''.join(text[i:i + 70] + '\n' for i in range(0, len(text), 70)) + '-----END OPENSSH PRIVATE KEY-----\n'
