"""Builds one machine of the fake company.

company.py knows who is who, systems.py knows the Linux version, machines.py
knows what runs there. This file puts them together: users, processes,
programs and a disk, all from the same facts.
"""
import base64
import hashlib
import random
import time

from .company import DAY, DOMAIN
from .disk import Disk
from .furniture import furnish, groups
from .living import log_text, make_proc
from .machines import BASE, ROLES, TIMERS
from .node import Node
from .systems import BUILT, COREUTILS, SIZES, packages

PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin'
FLAGS = ('fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht '
         'syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 '
         'sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm avx2 bmi1 bmi2')
KTHREADS = ['kthreadd', 'rcu_gp', 'rcu_par_gp', 'kworker/0:0H-kblockd', 'mm_percpu_wq', 'ksoftirqd/0', 'rcu_sched', 'migration/0', 'idle_inject/0', 'cpuhp/0']
PER_CPU = ['cpuhp/%d', 'idle_inject/%d', 'migration/%d', 'ksoftirqd/%d', 'kworker/%d:0H-kblockd']
MORE_THREADS = ['kdevtmpfs', 'netns', 'rcu_tasks_kthre', 'kauditd', 'khungtaskd', 'oom_reaper', 'writeback', 'kcompactd0', 'ksmd', 'khugepaged', 'kintegrityd', 'kblockd', 'blkcg_punt_bio', 'tpm_dev_wq',
                'ata_sff', 'md', 'edac-poller', 'devfreq_wq', 'watchdogd', 'kswapd0', 'ecryptfs-kthrea', 'kthrotld', 'acpi_thermal_pm', 'scsi_eh_0', 'scsi_tmf_0', 'ipv6_addrconf', 'kstrp', 'charger_manager',
                'jbd2/vda1-8', 'ext4-rsv-conver', 'jbd2/vdb1-8', 'ext4-rsv-conver', 'kaluad', 'kmpath_rdacd']
# Users of a fresh system: name, number, home, shell
PEOPLE = {
    'debian': [('root', 0, '/root', '/bin/bash'), ('daemon', 1, '/usr/sbin', 0), ('bin', 2, '/bin', 0), ('sys', 3, '/dev', 0), ('sync', 4, '/bin', '/bin/sync'), ('games', 5, '/usr/games', 0), ('man', 6, '/var/cache/man', 0),
               ('lp', 7, '/var/spool/lpd', 0), ('mail', 8, '/var/mail', 0), ('news', 9, '/var/spool/news', 0), ('uucp', 10, '/var/spool/uucp', 0), ('proxy', 13, '/bin', 0), ('www-data', 33, '/var/www', 0), ('backup', 34, '/var/backups', 0),
               ('list', 38, '/var/list', 0), ('irc', 39, '/var/run/ircd', 0), ('gnats', 41, '/var/lib/gnats', 0), ('nobody', 65534, '/nonexistent', 0), ('systemd-network', 100, '/run/systemd', 0), ('systemd-resolve', 101, '/run/systemd', 0),
               ('systemd-timesync', 102, '/run/systemd', 0), ('messagebus', 103, '/nonexistent', 0), ('syslog', 104, '/home/syslog', 0), ('_apt', 105, '/nonexistent', 0), ('uuidd', 107, '/run/uuidd', 0), ('sshd', 112, '/run/sshd', 0)],
    'redhat': [('root', 0, '/root', '/bin/bash'), ('bin', 1, '/bin', 0), ('daemon', 2, '/sbin', 0), ('adm', 3, '/var/adm', 0), ('lp', 4, '/var/spool/lpd', 0), ('sync', 5, '/sbin', '/bin/sync'), ('shutdown', 6, '/sbin', '/sbin/shutdown'),
               ('halt', 7, '/sbin', '/sbin/halt'), ('mail', 8, '/var/spool/mail', 0), ('operator', 11, '/root', 0), ('games', 12, '/usr/games', 0), ('ftp', 14, '/var/ftp', 0), ('nobody', 65534, '/', 0), ('dbus', 81, '/', 0),
               ('systemd-coredump', 999, '/', 0), ('systemd-resolve', 193, '/', 0), ('polkitd', 998, '/', 0), ('sssd', 996, '/', 0), ('chrony', 995, '/var/lib/chrony', 0), ('sshd', 74, '/var/empty/sshd', 0)],
}
OF_ROLE = {'web': [('redis', 114, '/var/lib/redis')], 'db': [('mysql', 106, '/nonexistent'), ('Debian-exim', 108, '/var/spool/exim4'), ('prometheus', 110, '/var/lib/prometheus')], 'files': [('ftp', 114, '/srv/ftp')],
           'corp': [('apache', 48, '/usr/share/httpd'), ('dirsrv', 389, '/usr/share/dirsrv'), ('postfix', 89, '/var/spool/postfix')], 'build': [('gitlab-runner', 997, '/home/gitlab-runner')],
           'gpu': [('nvidia-persistenced', 116, '/nonexistent')]}

NAMES = {'systemd-network': 'systemd Network Management,,,', 'systemd-resolve': 'systemd Resolver,,,', 'systemd-timesync': 'systemd Time Synchronization,,,', 'messagebus': '', 'syslog': '', '_apt': '', 'uuidd': '', 'sshd': '', 'list': 'Mailing List Manager',
         'irc': 'ircd', 'gnats': 'Gnats Bug-Reporting System (admin)', 'mysql': 'MySQL Server,,,', 'Debian-exim': '', 'prometheus': 'Prometheus daemon,,,', 'redis': '', 'ftp': 'ftp daemon,,,', 'nobody': 'nobody', 'dbus': 'System message bus',
         'systemd-coredump': 'systemd Core Dumper', 'polkitd': 'User for polkitd', 'sssd': 'User for sssd', 'chrony': '', 'apache': 'Apache', 'dirsrv': 'user for 389-ds-base', 'postfix': '', 'gitlab-runner': 'GitLab Runner'}


class World:
    busybox = 'BusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.5) multi-call binary.'

    def __init__(self, company, role, facts=None, box=None):
        spec = ROLES[role]
        self.co, self.role, self.box, self.system = company, role, box, spec['system']
        self.__dict__.update(facts or company.facts[role])
        self.label = box['name'] if box else self.host           # the name we use in our own notes
        self.rng = random.Random('machine:%s:%s' % (role if not box else box['name'], company.seed))
        self.net = company.net if not box else box['ip'].rsplit('.', 1)[0] + '.'
        self.flags, self.busy, self.flow = FLAGS, spec['busy'], spec['flow']
        self.gpu = spec.get('gpu')               # a graphics card, on one machine
        self.main_unit, self.rival, self.nightly, self.paths, self.chatter, self.boxes = spec['main'], None, None, [], [], []
        self.timers = TIMERS[self.system.family]
        self.modules = ['tcp_diag', 'inet_diag', 'nf_tables', 'nfnetlink', 'intel_rapl_msr', 'kvm_intel', 'kvm', 'joydev', 'input_leds', 'virtio_net', 'net_failover', 'virtio_blk', 'psmouse', 'ext4' if self.system.family == 'debian' else 'xfs', 'floppy']
        self.packages = packages(self.system, spec['extra'])
        self.neighbours = [(self.net + '1', '52:54:00:12:35:02')] + [(f['ip'], f['mac']) for r, f in company.facts.items() if r != role and r in ('db', 'web')] if not box else []
        root = '/dev/vda1' if not box else 'overlay'
        self.mounts = [('sysfs', '/sys', 'sysfs', 'rw,nosuid,nodev,noexec,relatime'), ('proc', '/proc', 'proc', 'rw,nosuid,nodev,noexec,relatime'), ('udev', '/dev', 'devtmpfs', 'rw,nosuid,noexec,relatime,size=%dk,mode=755' % (self.mem_kb // 2)),
                       ('devpts', '/dev/pts', 'devpts', 'rw,nosuid,noexec,relatime,gid=5,mode=620,ptmxmode=000'), ('tmpfs', '/run', 'tmpfs', 'rw,nosuid,nodev,noexec,relatime,size=%dk,mode=755' % (self.mem_kb // 10)),
                       (root, '/', ('ext4' if self.system.family == 'debian' else 'xfs') if not box else 'overlay', 'rw,relatime,errors=remount-ro' if not box else 'rw,relatime,lowerdir=/var/lib/docker/overlay2/l/K2P:/var/lib/docker/overlay2/l/9XQ'),
                       ('tmpfs', '/dev/shm', 'tmpfs', 'rw,nosuid,nodev')] + ([('/dev/vdb1', self.data_folder(), 'ext4' if self.system.family == 'debian' else 'xfs', 'rw,relatime')] if not box else [])
        self.disk = Disk()
        self.past = {}                           # log lines we already made
        self.installed = int(self.boot - self.rng.randint(90, 500) * DAY - self.rng.randint(0, DAY))
        self.fresh = True                        # what the installer made has the date of that day
        self._users()
        self._system()
        self._programs()
        self.fresh = False
        spec['fill'](self)
        self.fresh = True
        self._homes()
        furnish(self)
        self._dates()
        self._processes(BASE[self.system.family] + spec['services'] if not box else [], spec)
        make_proc(self)
        self._logs()

    def data_folder(self):
        return {'files': '/srv', 'web': '/var/www', 'db': '/var/lib/mysql', 'corp': '/srv', 'build': '/var/lib/docker', 'gpu': '/data'}.get(self.role, '/srv')

    # --- helpers for machines.py --------------------------------------------
    def _old(self, low=None, high=None):
        if low is not None:
            return int(self.boot - self.rng.randint(low * DAY, high * DAY))
        return self.installed + self.rng.randint(0, 700) if self.fresh else self.rng.randint(self.installed + DAY, max(self.installed + 2 * DAY, int(self.boot) - DAY))

    def _dates(self):
        """Folders the kernel makes are as old as the last start, and have odd sizes."""
        nodes = self.disk.nodes
        for path, mode, size, t in (('/proc', 0o555, 0, self.boot), ('/sys', 0o555, 0, self.boot), ('/dev', 0o755, 3900, self.boot), ('/run', 0o755, 940, self.boot + 40), ('/dev/shm', 0o1777, 40, self.boot), ('/dev/pts', 0o755, 0, self.boot), ('/lost+found', 0o700, 16384, self.installed)):
            if path in nodes:
                nodes[path].mode, nodes[path].size, nodes[path].mtime = mode, size, int(t)
        for path in ('/etc', '/root', '/var/log'):
            nodes[path].mtime = int(time.time()) - self.rng.randint(1, 9) * 86400 - 4000
        homes = [(home + '/', self.users[p][0]) for p in self.people for home in [self.users[p][1]] if home.startswith('/home/')]
        for path, n in nodes.items():
            if not n.uid and path.startswith('/home/'):
                n.uid = n.gid = next((u for h, u in homes if path.startswith(h)), 0)
            if n.kind == 'd' and path.startswith(('/usr/bin', '/usr/sbin')):
                n.size, n.mtime = (36864 if path == '/usr/bin' else 20480), int(self.boot) - 9 * DAY

    def node(self, kind, text, **kw):
        owner = kw.pop('owner', 0)
        uid = self.users.get(owner, (0,))[0] if owner else 0
        return Node(kind, text, **{'uid': uid, 'gid': self.first.get(owner, uid) if owner else 0, 'mtime': self._old(), **kw})

    def file(self, path, text, **kw):
        self.disk.add(path, self.node('f', text, **kw))

    def folder(self, path, **kw):
        if path not in self.disk.nodes or kw:
            self.disk.add(path, self.node('d', '', **kw))

    def link(self, path, to):
        self.disk.add(path, self.node('l', to))

    def sized(self, path, size, magic='', **kw):
        """A big file. What is inside is made only when somebody reads it."""
        self.file(path, lambda: magic + noise(path, min(size, 65536) - len(magic)), size=size, **kw)

    def program(self, path, size, **kw):
        self.file(path, lambda: elf(path, size), size=size, mode=0o755, **kw)

    def noise(self, label, lines):
        raw = base64.b64encode(random.Random('%s:%s' % (label, self.co.seed)).randbytes(48 * lines)).decode()
        return ''.join(raw[i:i + 64] + '\n' for i in range(0, len(raw), 64))

    def capitals(self, label, n):
        r = random.Random('%s:%s' % (label, self.co.seed))
        return ''.join(r.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ234567') for _ in range(n))

    def hexes(self, label, n):
        return hashlib.sha512(('%s:%s' % (label, self.co.seed)).encode('utf-8', 'replace')).hexdigest()[:n]

    def keypair(self, folder, label, note, name, owner):
        self.folder(folder, mode=0o700, owner=owner)
        self.file(f'{folder}/{name}', self.co.private_key(label, note), mode=0o600, owner=owner, tag='bait')
        self.file(f'{folder}/{name}.pub', self.co.public_key(label, note) + '\n', owner=owner)
        if folder + '/authorized_keys' not in self.disk.nodes:
            self.file(folder + '/authorized_keys', '', mode=0o600, owner=owner)

    def known(self, *roles):
        f = self.co.facts
        return ''.join('%s,%s %s\n' % (f[r]['host'], f[r]['ip'], self.co.public_key('host-' + r, '').strip()) for r in roles)

    def tree(self, top):
        return [(p.lstrip('/'), n) for p, n in self.disk.nodes.items() if p == top or p.startswith(top + '/')]

    def backups(self, name, days, gigabytes, second, pack):
        now = int(time.time())
        for i in range(days):
            day = now - now % DAY - i * DAY + second
            if day > now:
                day -= days * DAY
            self.sized(name % time.strftime('%F', time.gmtime(day)), int(self.rng.uniform(*gigabytes) * 10 ** 9), magic='\x1f\udc8b\x08\0', mtime=day, tag='bait', mode=0o640)
            self.disk.nodes[name % time.strftime('%F', time.gmtime(day))].pack = pack

    def nginx(self, sites):
        self.file('/etc/nginx/nginx.conf', 'user www-data;\nworker_processes auto;\npid /run/nginx.pid;\ninclude /etc/nginx/modules-enabled/*.conf;\n\nevents {\n\tworker_connections 768;\n}\n\nhttp {\n\tsendfile on;\n\tkeepalive_timeout 65;\n'
                  '\tinclude /etc/nginx/mime.types;\n\taccess_log /var/log/nginx/access.log;\n\terror_log /var/log/nginx/error.log;\n\tgzip on;\n\tinclude /etc/nginx/conf.d/*.conf;\n\tinclude /etc/nginx/sites-enabled/*;\n}\n')
        for n in ('conf.d', 'modules-enabled', 'snippets'):
            self.folder('/etc/nginx/' + n)
        for name, text in sites.items():
            self.file('/etc/nginx/sites-available/' + name, text)
            self.link('/etc/nginx/sites-enabled/' + name, '/etc/nginx/sites-available/' + name)

    def tables(self):
        from .database import TABLES
        return {db: {t: spec[0] for t, spec in tables.items()} for db, tables in TABLES.items()}

    def dump(self, name, sh=None):
        from .database import dump
        return dump(self.co, name)

    # --- a normal Linux -------------------------------------------------------
    def _users(self):
        s, co = self.system, self.co
        nologin = '/usr/sbin/nologin' if s.family == 'debian' else '/sbin/nologin'
        rows = [(n, u, h, sh or nologin) for n, u, h, sh in PEOPLE[s.family]] + [(n, u, h, nologin) for n, u, h in OF_ROLE.get(self.role, [])]
        if not self.box:
            names = [s.first_user, *co.people[:2], 'admin', 'deploy'] if self.role in ('files', 'web', 'gpu') else [s.first_user, *co.people[:3 if self.role == 'corp' else 2], 'deploy']
            rows += [(n, 1000 + i, '/home/' + n, '/bin/bash') for i, n in enumerate(names)]
        self.rows = rows
        self.users = {n: (uid, home) for n, uid, home, _ in rows}
        self.people = [n for n, uid, _, _ in rows if 1000 <= uid < 60000]
        members = {s.admins: [s.first_user, co.people[0]] + (['deploy'] if self.role == 'web' else []), 'docker': ['deploy', s.first_user] if self.role == 'build' else []}
        self.all_groups, self.first = groups(s, rows)          # [(number, name)], {user: number of the first group}
        names = dict(self.all_groups)
        self.groups = {n: [(self.first[n], names[self.first[n]])] for n, *_ in rows}
        for n in members[s.admins]:
            if n in self.groups:
                self.groups[n].append((s.admin_gid, s.admins))
        if s.family == 'debian' and not self.box:
            self.groups[s.first_user] = [(1000, s.first_user), (4, 'adm'), (24, 'cdrom'), (27, 'sudo'), (30, 'dip'), (46, 'plugdev')]
        for n in members['docker']:
            self.groups[n].append((998, 'docker'))

    def _system(self):
        s, f = self.system, self.file
        self.disk.nodes['/'].mtime = self._old()
        for p in ('/boot', '/dev', '/etc', '/home', '/media', '/mnt', '/opt', '/proc', '/run', '/srv', '/sys', '/usr/bin', '/usr/sbin', '/usr/games', '/usr/include', '/usr/src', '/usr/local/bin', '/usr/local/sbin', '/usr/local/lib',
                  '/usr/local/share', '/usr/lib/systemd/system', '/usr/share', '/var/log', '/var/cache', '/var/lib', '/var/spool/cron', '/var/www', '/var/backups', '/var/opt', '/dev/shm', '/dev/pts'):
            self.folder(p)
        self.folder('/root', mode=0o700 if s.family == 'debian' else 0o550)
        if not self.box:
            self.folder('/lost+found', mode=0o700)
        self.folder('/tmp', mode=0o1777, mtime=int(time.time()) - 900)
        self.folder('/var/tmp', mode=0o1777)
        if not self.box:                         # systemd makes these at every start
            for name in ('.ICE-unix', '.Test-unix', '.X11-unix', '.XIM-unix', '.font-unix'):
                self.folder('/tmp/' + name, mode=0o1777, mtime=int(self.boot) + 3)
            for top in ('/tmp', '/var/tmp'):
                for unit in ('systemd-logind', 'systemd-resolved') if s.name == 'Ubuntu' else ('systemd-logind',):
                    self.folder('%s/systemd-private-%s-%s.service-%s' % (top, self.uuid.replace('-', ''), unit, ''.join(self.rng.choice('abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(6))), mode=0o700, mtime=int(self.boot) + 4)
        self.folder('/var/spool/cron/crontabs' if s.family == 'debian' else '/var/spool/cron', mode=0o1730)
        for name in ('bin', 'sbin', 'lib', 'lib64') + (('lib32', 'libx32') if s.name == 'Ubuntu' else ()):
            self.link('/' + name, 'usr/' + name)
        for d in ('/usr/lib64', '/usr/lib32', '/usr/libx32') if s.name == 'Ubuntu' else ('/usr/lib64',):
            self.folder(d)
        for name in ('null', 'zero', 'random', 'urandom', 'tty', 'full', 'console', 'ptmx'):
            self.disk.add('/dev/' + name, Node('c', '', mode=0o666, mtime=self.boot))
        for name in ('vda', 'vda1', 'vdb', 'vdb1') if not self.box else ():
            self.disk.add('/dev/' + name, Node('b', '', mode=0o660, gid=6, mtime=self.boot))
        for name, to in (('fd', '/proc/self/fd'), ('stdin', '/proc/self/fd/0'), ('stdout', '/proc/self/fd/1'), ('stderr', '/proc/self/fd/2')):
            self.link('/dev/' + name, to)
        self.link('/var/run', '/run')
        self.link('/var/lock', '/run/lock')
        self.folder('/run/lock', mode=0o1777)
        self.file('/run/utmp', '', size=1152)
        if not self.box:
            for name, size in (('vmlinuz', 11776280), ('initrd.img' if s.family == 'debian' else 'initramfs', 52119840), ('config', 237880), ('System.map', 4763512)):
                self.sized(f'/boot/{name}-{s.kernel}' + ('.img' if name == 'initramfs' else ''), size, magic='MZ\0' if name == 'vmlinuz' else '', mode=0o600)
            self.folder('/boot/grub' + ('' if s.family == 'debian' else '2'))
            self.folder('/usr/lib/modules/' + s.kernel)
            self.folder(f'/usr/lib/modules/{s.kernel}/kernel/drivers')

        db, web = self.co.facts['db'], self.co.facts['web']
        f('/etc/hostname', self.host + '\n')
        f('/etc/machine-id', self.uuid.replace('-', '') + '\n', mode=0o444)
        if self.box:
            f('/etc/hosts', f'127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n{self.ip}\t{self.host}\n')
            f('/.dockerenv', '')
        elif s.family == 'debian':
            f('/etc/hosts', f'127.0.0.1 localhost\n127.0.1.1 {self.host}.{DOMAIN} {self.host}\n{db["ip"]} db-01.{DOMAIN} db-01\n{web["ip"]} portal.{DOMAIN} portal web-01\n\n'
                            '::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n')
        else:
            f('/etc/hosts', f'127.0.0.1   localhost localhost.localdomain localhost4 localhost4.localdomain4\n::1         localhost localhost.localdomain localhost6 localhost6.localdomain6\n{self.ip} {self.host}.{DOMAIN} {self.host}\n')
        f('/etc/resolv.conf', (f'nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch {DOMAIN}\n' if s.name == 'Ubuntu' else f'search {DOMAIN}\nnameserver {self.co.net}3\n'))
        f('/etc/nsswitch.conf', 'passwd:         files systemd\ngroup:          files systemd\nshadow:         files\nhosts:          files dns\nnetworks:       files\nservices:       db files\n')
        f('/etc/shells', '# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/bin/dash\n')
        f('/etc/profile', '# /etc/profile: system-wide .profile file for the Bourne shell (sh(1))\n# and Bourne compatible shells (bash(1), ksh(1), ash(1), ...).\n\nif [ -d /etc/profile.d ]; then\n  for i in /etc/profile.d/*.sh; do\n    if [ -r $i ]; then\n      . $i\n    fi\n  done\n  unset i\nfi\n')
        self.folder('/etc/profile.d')
        proxy = f'http://{self.co.net}2:3128'
        f('/etc/environment', 'PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/usr/games:/usr/local/games"\n' + (f'http_proxy="{proxy}"\nhttps_proxy="{proxy}"\nno_proxy="localhost,127.0.0.1,.{DOMAIN}"\n' if not self.box else ''))
        fs = 'ext4' if s.family == 'debian' else 'xfs'
        f('/etc/fstab', f'# /etc/fstab: static file system information.\n# <file system> <mount point>   <type>  <options>       <dump>  <pass>\nUUID={self.uuid} / {fs} errors=remount-ro 0 1\n/dev/vdb1 {self.data_folder()} {fs} defaults 0 2\n/swap.img none swap sw 0 0\n')
        f('/etc/ssh/sshd_config', ('Include /etc/ssh/sshd_config.d/*.conf\n' if s.family == 'debian' else 'HostKey /etc/ssh/ssh_host_rsa_key\nHostKey /etc/ssh/ssh_host_ecdsa_key\nHostKey /etc/ssh/ssh_host_ed25519_key\nSyslogFacility AUTHPRIV\n')
          + 'PermitRootLogin yes\nPasswordAuthentication yes\nChallengeResponseAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\nAcceptEnv LANG LC_*\nSubsystem sftp ' + ('/usr/lib/openssh/sftp-server' if s.family == 'debian' else '/usr/libexec/openssh/sftp-server') + '\n')
        f('/etc/ssh/ssh_config', 'Host *\n    SendEnv LANG LC_*\n    HashKnownHosts no\n    GSSAPIAuthentication yes\n')
        front = self.role == self.co.front and self.co.host_keys
        for i, kind in enumerate(('rsa', 'ecdsa', 'ed25519')):
            f(f'/etc/ssh/ssh_host_{kind}_key.pub', self.co.host_keys[i] if front else self.co.public_key('host-' + self.role, 'root@' + self.host) + '\n')
            f(f'/etc/ssh/ssh_host_{kind}_key', self.co.private_key('hostkey-' + self.role + kind, 'root@' + self.host), mode=0o600)
        f('/etc/crontab', '# /etc/crontab: system-wide crontab\nSHELL=/bin/sh\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n'
          '25 6\t* * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )\n47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.weekly )\n')
        for d in ('cron.d', 'cron.daily', 'cron.hourly', 'cron.weekly', 'cron.monthly', 'systemd/system', 'security', 'ssl/certs', 'pam.d', 'default', 'skel', 'opt', 'modprobe.d', 'sysctl.d', 'logrotate.d', 'alternatives', 'udev/rules.d'):
            self.folder('/etc/' + d)
        f('/etc/cron.daily/logrotate', '#!/bin/sh\n\ntest -x /usr/sbin/logrotate || exit 0\n/usr/sbin/logrotate /etc/logrotate.conf\nEXITVALUE=$?\nexit $EXITVALUE\n', mode=0o755)
        f('/etc/logrotate.conf', 'weekly\nrotate 4\ncreate\ninclude /etc/logrotate.d\n')
        f('/etc/login.defs', 'MAIL_DIR        /var/mail\nPASS_MAX_DAYS   99999\nPASS_MIN_DAYS   0\nPASS_WARN_AGE   7\nUID_MIN                  1000\nUID_MAX                 60000\nENCRYPT_METHOD SHA512\n')
        f('/etc/sysctl.conf', '#net.ipv4.ip_forward=1\n#kernel.sysrq=438\n')
        f('/etc/sudoers', f'Defaults\tenv_reset\nDefaults\tmail_badpass\nDefaults\tsecure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"\n\nroot\tALL=(ALL:ALL) ALL\n%{s.admins}\tALL=(ALL:ALL) ALL\n\n#includedir /etc/sudoers.d\n', mode=0o440)
        f('/etc/sudoers.d/README', '#\n# As of Debian version 1.7.2p1-1, the default /etc/sudoers file created on\n# installation of the package now includes the directive: #includedir /etc/sudoers.d\n#\n', mode=0o440)
        f('/etc/timezone', 'Etc/UTC\n')
        self.link('/etc/localtime', '/usr/share/zoneinfo/Etc/UTC')
        self.file('/usr/share/zoneinfo/Etc/UTC', 'TZif2' + '\0' * 109)
        for d in ('doc', 'man/man1', 'man/man8', 'zoneinfo/Europe', 'perl5', 'python3', 'bash-completion', 'ca-certificates', 'locale', 'keyrings', 'misc', 'terminfo'):
            self.folder('/usr/share/' + d)
        for d in ('systemd', 'dbus', 'logrotate', 'misc', 'sudo', 'private', 'polkit-1') + (('dpkg/info', 'apt/lists', 'ucf', *(('snapd',) if s.name == 'Ubuntu' else ())) if s.family == 'debian' else ('rpm', 'dnf', 'selinux', 'sss')):
            self.folder('/var/lib/' + d)
        f('/etc/os-release', self.release())
        self.disk.add('/usr/lib/os-release', self.disk.nodes['/etc/os-release'])
        if s.family == 'debian':
            f('/etc/debian_version', s.debian + '\n')
            f('/etc/issue', s.pretty.replace(' (bullseye)', '') + ' \\n \\l\n\n')
            f('/etc/issue.net', s.pretty.replace(' (bullseye)', '') + '\n')
            f('/etc/hosts.deny', '# /etc/hosts.deny: list of hosts that are _not_ allowed to access the system.\n#                  See the manual pages hosts_access(5) and hosts_options(5).\n')
            f('/etc/hosts.allow', '# /etc/hosts.allow: list of hosts that are allowed to access the system.\n#                   See the manual pages hosts_access(5) and hosts_options(5).\n')
            mirror = 'http://archive.ubuntu.com/ubuntu' if s.name == 'Ubuntu' else 'http://deb.debian.org/debian'
            f('/etc/apt/sources.list', ''.join(f'deb {mirror} {s.codename}{x} {"main restricted universe multiverse" if s.name == "Ubuntu" else "main"}\n' for x in ('', '-updates', '-security' if s.name == 'Ubuntu' else '')[:3 if s.name == 'Ubuntu' else 2]))
            f('/etc/apt/apt.conf.d/95proxy', f'Acquire::http::Proxy "{proxy}";\nAcquire::https::Proxy "{proxy}";\n')
            for d in ('init.d', 'apt/sources.list.d', 'apt/trusted.gpg.d', 'network/interfaces.d', 'dpkg/dpkg.cfg.d', 'ld.so.conf.d', 'perl', 'python3', 'rc0.d', 'rc3.d', 'rc5.d'):
                self.folder('/etc/' + d)
            if s.name == 'Ubuntu':
                f('/etc/lsb-release', f'DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE={s.version}\nDISTRIB_CODENAME={s.codename}\nDISTRIB_DESCRIPTION="{s.pretty}"\n')
                f('/etc/netplan/50-cloud-init.yaml', f'network:\n    version: 2\n    ethernets:\n        {s.iface}:\n            addresses: [{self.ip}/24]\n            gateway4: {self.net}1\n            nameservers:\n                addresses: [{self.net}3]\n                search: [{DOMAIN}]\n', mode=0o600)
                self.folder('/etc/update-motd.d')
                self.folder('/snap/bin')
                f('/etc/rc.local', '#!/bin/sh -e\nexit 0\n', mode=0o755) if self.role == 'files' else None
            elif not self.box:
                f('/etc/network/interfaces', f'source /etc/network/interfaces.d/*\n\nauto lo\niface lo inet loopback\n\nallow-hotplug {s.iface}\niface {s.iface} inet static\n\taddress {self.ip}/24\n\tgateway {self.net}1\n')
                f('/etc/motd', '\nThe programs included with the Debian GNU/Linux system are free software;\nthe exact distribution terms for each program are described in the\nindividual files in /usr/share/doc/*/copyright.\n\nDebian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent\npermitted by applicable law.\n')
        else:
            for n in ('redhat-release', 'rocky-release', 'system-release', 'centos-release'):
                f('/etc/' + n, 'Rocky Linux release 8.10 (Green Obsidian)\n')
            f('/etc/issue', '\\S\nKernel \\r on an \\m\n\n')
            f(f'/etc/sysconfig/network-scripts/ifcfg-{s.iface}', f'TYPE=Ethernet\nBOOTPROTO=none\nNAME={s.iface}\nDEVICE={s.iface}\nONBOOT=yes\nIPADDR={self.ip}\nPREFIX=24\nGATEWAY={self.net}1\nDNS1=127.0.0.1\n')
            f('/etc/yum.repos.d/Rocky-BaseOS.repo', '[baseos]\nname=Rocky Linux $releasever - BaseOS\nmirrorlist=https://mirrors.rockylinux.org/mirrorlist?arch=$basearch&repo=BaseOS-$releasever\ngpgcheck=1\nenabled=1\n')
            f('/etc/dnf/dnf.conf', f'[main]\ngpgcheck=1\ninstallonly_limit=3\nclean_requirements_on_remove=True\nbest=True\nproxy={proxy}\n')
            for d in ('rc.d/init.d', 'firewalld/zones', 'selinux/targeted', 'audit/rules.d', 'tuned', 'yum'):
                self.folder('/etc/' + d)
        f('/etc/passwd', ''.join(f'{n}:x:{u}:{self.first[n]}:{NAMES.get(n, n) if u < 1000 or u > 60000 else n.title() if n in self.co.people else ""}{",,," if 1000 <= u < 60000 and s.family == "debian" else ""}:{h}:{sh}\n' for n, u, h, sh in self.rows))
        members = {g: [] for _, g in self.all_groups}
        for n, gs in self.groups.items():
            for gid, g in gs[1:]:
                members.setdefault(g, []).append(n)
        numbers = {g: gid for gid, g in self.all_groups} | {g: gid for gs in self.groups.values() for gid, g in gs}
        f('/etc/group', ''.join('%s:x:%d:%s\n' % (g, numbers[g], ','.join(who)) for g, who in sorted(members.items(), key=lambda x: (numbers[x[0]] > 60000, numbers[x[0]] > 99, numbers[x[0]]))))
        lines = []
        for n, uid, _, shell in self.rows:
            lock = '*' if s.family == 'debian' or uid else '!!'
            if shell == '/bin/bash' and n != 'admin':
                raw = hashlib.sha512((self.uuid + n).encode('utf-8', 'replace')).digest() + hashlib.sha512(n.encode('utf-8', 'replace')).digest()
                lock = '$6$' + base64.b64encode(raw[:12], b'./').decode() + '$' + base64.b64encode(raw[:64], b'./').decode()[:86]
            lines.append(f'{n}:{lock}:{int(self._old() / DAY)}:0:99999:7:::\n')
        secret = dict(mode=0o640 if s.family == 'debian' else 0, gid=42 if s.family == 'debian' else 0)
        f('/etc/shadow', ''.join(lines), **secret)
        guarded = ''.join('%s:%s::%s\n' % (g, '*' if numbers[g] < 1000 else '!', ','.join(who)) for g, who in members.items())
        f('/etc/gshadow', guarded, **secret)
        for name in ('passwd', 'shadow', 'group', 'gshadow'):       # how it was before the last change
            old = self.disk.nodes['/etc/' + name].data
            f('/etc/%s-' % name, old[:old.rstrip('\n').rfind('\n') + 1], **(secret if 'shadow' in name else {'mode': 0o600 if s.family == 'debian' else 0o644}))

    def release(self):
        s = self.system
        if s.name == 'Ubuntu':
            long = {'20.04': 'VERSION="20.04.6 LTS (Focal Fossa)"', '22.04': 'VERSION="22.04.5 LTS (Jammy Jellyfish)"'}[s.version]
            return (f'NAME="Ubuntu"\n{long}\nID=ubuntu\nID_LIKE=debian\nPRETTY_NAME="{s.pretty}"\nVERSION_ID="{s.version}"\nHOME_URL="https://www.ubuntu.com/"\nSUPPORT_URL="https://help.ubuntu.com/"\n'
                    f'BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\nPRIVACY_POLICY_URL="https://www.ubuntu.com/legal/terms-and-policies/privacy-policy"\nVERSION_CODENAME={s.codename}\nUBUNTU_CODENAME={s.codename}\n')
        if s.family == 'debian':
            return (f'PRETTY_NAME="{s.pretty}"\nNAME="Debian GNU/Linux"\nVERSION_ID="11"\nVERSION="11 (bullseye)"\nVERSION_CODENAME=bullseye\nID=debian\nHOME_URL="https://www.debian.org/"\n'
                    'SUPPORT_URL="https://www.debian.org/support"\nBUG_REPORT_URL="https://bugs.debian.org/"\n')
        return ('NAME="Rocky Linux"\nVERSION="8.10 (Green Obsidian)"\nID="rocky"\nID_LIKE="rhel centos fedora"\nVERSION_ID="8.10"\nPLATFORM_ID="platform:el8"\nPRETTY_NAME="Rocky Linux 8.10 (Green Obsidian)"\nANSI_COLOR="0;32"\n'
                'LOGO="fedora-logo-icon"\nCPE_NAME="cpe:/o:rocky:rocky:8:GA"\nHOME_URL="https://rockylinux.org/"\nBUG_REPORT_URL="https://bugs.rockylinux.org/"\nROCKY_SUPPORT_PRODUCT="Rocky-Linux-8"\nROCKY_SUPPORT_PRODUCT_VERSION="8.10"\n')

    def _programs(self):
        from .commands import missing_on
        gone, release = missing_on(self), {'ubuntu20': 1743500000, 'ubuntu22': 1743900000, 'debian11': 1725100000, 'slim': 1725100000, 'rocky8': 1716500000}[self.system.id]
        for name, path in self.co.commands:
            if name in gone or name == 'lockr' and self.role != self.co.front:
                continue
            r, build = random.Random(self.system.id + path), self.system.id
            size, day = r.randrange(22408, 180000, 8), release - r.randrange(400) * DAY
            size = SIZES.get(build, {}).get(name, size)
            if name in COREUTILS:
                day = BUILT[build] + r.randrange(8) * 7
            # "lockr" is a copy of chattr that somebody left here (people.py)
            self.disk.add(path, Node('f', lambda p='/usr/bin/chattr' if name == 'lockr' else path, n=size: elf(p, n), mode=0o4755 if name in ('sudo', 'su', 'passwd', 'mount', 'chsh') else 0o755, size=size, mtime=day, cmd=name))
        if self.system.family == 'debian':
            short = '.'.join(self.system.python.split('.')[:2])
            for name, real in (('python3', '/usr/bin/python' + short), ('perl', '/usr/bin/perl' + self.system.perl)):
                if '/usr/bin/' + name in self.disk.nodes:
                    self.disk.add(real, self.disk.nodes['/usr/bin/' + name])
            if '/usr/bin/python3' in self.disk.nodes:
                self.disk.add('/usr/bin/python3', Node('l', 'python' + short, mtime=release - 90 * DAY))

    def trail(self, home, who):
        """The first user of a cloud machine: somebody works with it, and shows the way further in."""
        notes, build = '/root/notes.txt' in self.disk.nodes, self.co.facts['build']['host']
        red = self.system.family == 'redhat'
        lines = [*(['sudo dnf check-update', 'sudo dnf update'] if red else ['sudo apt update', 'sudo apt upgrade']), 'df -h', 'sudo -i', 'top' if red else 'htop', 'sudo systemctl status ' + ('sshd' if red else 'ssh'), 'sudo tail -50 /var/log/%s' % self.system.auth_log]
        lines += ['sudo cat /root/notes.txt'] if notes else []
        lines += ['sudo ssh deploy@' + build] if self.role in ('files', 'gpu') else ['ping -c 3 ' + build] if self.role != 'build' else ['docker ps']
        if home + '/.bash_history' not in self.disk.nodes:
            self.file(home + '/.bash_history', '\n'.join(lines + ['sudo -i', 'exit', '']), mode=0o600, owner=who, tag='bait')
        self.folder(home + '/.cache', mode=0o700, owner=who)
        self.file(home + '/.cache/motd.legal-displayed', '', owner=who)

    def _homes(self):
        s = self.system
        skel = BASHRC if s.family == 'debian' else BASHRC_RED
        for who in ['root'] + self.people:
            home = self.users[who][1]
            self.folder(home, mode=(0o750 if s.id == 'ubuntu22' else 0o755 if s.family == 'debian' else 0o700), owner=who) if who != 'root' else None
            for name, text in (('.bashrc', skel if who != 'root' else ROOT_BASHRC if s.name == 'Ubuntu' else BASHRC_RED if s.family == 'redhat' else DEBIAN_ROOT_BASHRC),
                               ('.profile' if s.family == 'debian' else '.bash_profile', PROFILE), ('.bash_logout', '# ~/.bash_logout: executed by bash(1) when login shell exits.\n')):
                if home + '/' + name not in self.disk.nodes and not (who == 'root' and name == '.bash_logout' and s.family == 'debian'):
                    self.file(home + '/' + name, text, owner=who, size=self.usual_size(name, who == 'root'))
        if '/root/.ssh' not in self.disk.nodes and not self.box:
            self.folder('/root/.ssh', mode=0o700)
        for i, who in enumerate(self.people if not self.box else ()):        # people leave traces
            home = self.users[who][1]
            if who == s.first_user:
                self.trail(home, who)
                self.file(home + '/.sudo_as_admin_successful' if s.family == 'debian' else home + '/.lesshst', '', owner=who)
            if home + '/.ssh' not in self.disk.nodes and who != 'admin':
                self.folder(home + '/.ssh', mode=0o700, owner=who)
                self.file(home + '/.ssh/authorized_keys', self.co.public_key('laptop:' + (who if who in self.co.people else self.co.people[0]), '%s@laptop' % (who if who in self.co.people else self.co.people[0])) + '\n', mode=0o600, owner=who)
            if who in self.co.people:
                self.folder(home + '/.cache', mode=0o700, owner=who)
                self.file(home + '/.viminfo', '# This viminfo file was generated by Vim %s.\n# You may edit it if you\'re careful!\n\n# Viminfo version\n|1,4\n\n# Value of \'encoding\' when this file was written\n*encoding=utf-8\n' % s.vim, mode=0o600, owner=who)
        for name, text in (('.bashrc', skel), ('.profile' if s.family == 'debian' else '.bash_profile', PROFILE), ('.bash_logout', '# ~/.bash_logout\n')):
            self.file('/etc/skel/' + name, text, size=self.usual_size(name))

    def usual_size(self, name, root=False):
        """These files are the same everywhere, and many people know how big they are."""
        if self.system.family == 'redhat':
            return {'.bashrc': 176 if root else 376, '.bash_profile': 176 if root else 141, '.bash_logout': 18}[name]
        return {'.bashrc': (3106 if self.system.name == 'Ubuntu' else 571) if root else 3771 if self.system.name == 'Ubuntu' else 3526, '.profile': 161 if root else 807, '.bash_logout': 220}[name]

    def _processes(self, services, spec):
        r, out, self.ports, self.services = self.rng, [], [], {}
        day = time.strftime('%b%d', time.gmtime(self.boot))

        def add(user, pid, ppid, rss, cmd, stat='Ss', cpu=0.0, mem=None, unit=None, vsz=None):
            vsz = vsz if vsz is not None else 0 if not rss else rss * (3 if rss > 10 ** 6 else 9) + sum(map(ord, cmd)) % 900 * 4
            out.append(dict(user=user, pid=pid, ppid=ppid, cpu=cpu, mem=round(rss * 100 / self.mem_kb, 1) if mem is None else mem, vsz=vsz, rss=rss, tty='tty1' if 'tty1' in cmd else '?', stat=stat, start=day, cmd=cmd, unit=unit, t=self.boot))
        if self.box:
            add('root', 1, 0, 61220, self.box['cmd'].strip('"').replace('…', 'ypoint.sh'), 'Ssl', cpu=.2)
        else:
            add('root', 1, 0, 12940, '/sbin/init' if self.system.family == 'debian' else '/usr/lib/systemd/systemd --switched-root --system --deserialize 17', vsz=168860)
            pid = 2
            for name in KTHREADS + [n % c for c in range(1, self.cores) for n in PER_CPU] + MORE_THREADS:
                add('root', pid, 0 if pid == 2 else 2, 0, '[%s]' % name, 'S' if name.split('/')[0] in ('kthreadd', 'migration', 'ksoftirqd', 'cpuhp', 'kauditd', 'oom_reaper', 'kdevtmpfs') else 'I<' if 'H' in name else 'I')
                pid += 1 if r.random() < .8 else 2
            pid = max(pid, r.randint(370, 400))
            for unit, about, procs, ports in services:
                pid += r.randint(3, 60)
                main = pid
                for i, (user, cmd, rss) in enumerate(procs):
                    big = rss > 10 ** 6
                    add(user, pid, 1 if i == 0 else main, rss, cmd, 'Ssl' if big or 'daemon' in cmd else 'Ss' if i == 0 else 'S', unit=unit, cpu=round(self.busy * 60, 1) if big else round(self.busy * 3, 1) if rss > 90000 else 0.0)
                    pid += 1 if i + 1 < len(procs) else 0
                self.services[unit] = dict(unit=unit, about=about, pid=main, rss=sum(p[2] for p in procs), at=self.boot + 4 + (main - 370) // 40, ports=ports, tasks=len(procs))
                word = procs[0][1].split()[0].rstrip(':').rsplit('/', 1)[-1]
                self.ports += [(kind, addr, port, word if word != 'fd' else unit, main) for kind, addr, port in ports]
            if spec.get('rival'):
                self.rival = r.randint(9000, 20000)
                add('www-data', self.rival, 1, 2388200, '/tmp/.x/kdevtmpfsi', 'Ssl', cpu=round(self.busy * 100, 1) - 4, vsz=2441336)
            for i in range(self.cores // 2 + 3):
                add('root', r.randint(20000, 60000), 2, 0, '[kworker/%d:%d-%s]' % (i % self.cores, r.randint(0, 3), r.choice(['events', 'mm_percpu_wq', 'events_power_efficient', 'cgroup_destroy'])), 'I')
        for p in out:
            if self.gpu and 'gate-vision' in p['cmd']:
                p.update(gpu=1886, cpu=18.7)
        self.processes = sorted(out, key=lambda p: p['pid'])
        self.by_pid = {p['pid']: p for p in self.processes}
        self.top_pid = r.randint(61000, 90000) if not self.box else 40

    def pid_of(self, program):
        name = program.split('/')[0]
        return next((p['pid'] for p in self.processes if name in p['cmd'].split()[0]), 1)

    def _logs(self):
        s, log = self.system, lambda path, kind, mode=0o640: self.file('/var/log/' + path, log_text(self, kind), mode=mode, tag='live', mtime=0, gid=4 if s.family == 'debian' else 0)
        if self.box:
            return
        log(s.auth_log, 'auth')
        log(s.main_log, 'main')
        if self.paths:
            log('nginx/access.log' if s.family == 'debian' else 'httpd/access_log', 'access')
        self.file('/var/log/dpkg.log' if s.family == 'debian' else '/var/log/dnf.log', ''.join('%s status installed %s:amd64 %s\n' % (time.strftime('%F %T', time.gmtime(self._old(20, 90))), n, v) for n, v in list(self.packages.items())[:14]))
        for name, size in (('lastlog', 292292), ('wtmp', 48384), ('btmp', 384 * 2914 if self.role == self.co.front else 384), ('faillog', 32064)):
            self.file('/var/log/' + name, lambda n=size: '\0' * min(n, 65536), size=size, mode=0o660 if name == 'btmp' else 0o664, gid=43 if s.family == 'debian' else 22, mtime=int(time.time()) - 5000)
        for d in ('journal', 'apt', 'unattended-upgrades', 'installer') if s.family == 'debian' else ('journal', 'audit', 'samba', 'sssd', 'tuned', 'anaconda'):
            self.folder('/var/log/' + d)
        from .system import dmesg_text
        self.file('/var/log/dmesg', dmesg_text(self), mode=0o640, mtime=self.boot + 9)


ROOT_BASHRC = '''# ~/.bashrc: executed by bash(1) for non-login shells.
# see /usr/share/doc/bash/examples/startup-files (in the package bash-doc)
# for examples

# If not running interactively, don't do anything
[ -z "$PS1" ] && return

HISTCONTROL=ignoredups:ignorespace
shopt -s histappend
HISTSIZE=1000
HISTFILESIZE=2000
shopt -s checkwinsize

# enable color support of ls and also add handy aliases
if [ -x /usr/bin/dircolors ]; then
    test -r ~/.dircolors && eval "$(dircolors -b ~/.dircolors)" || eval "$(dircolors -b)"
    alias ls='ls --color=auto'
    alias grep='grep --color=auto'
    alias fgrep='fgrep --color=auto'
    alias egrep='egrep --color=auto'
fi

# some more ls aliases
alias ll='ls -alF'
alias la='ls -A'
alias l='ls -CF'
'''
BASHRC = ROOT_BASHRC.replace('[ -z "$PS1" ] && return', 'case $- in\n    *i*) ;;\n      *) return;;\nesac')
DEBIAN_ROOT_BASHRC = '''# ~/.bashrc: executed by bash(1) for non-login shells.

# Note: PS1 and umask are already set in /etc/profile. You should not
# need this unless you want different defaults for root.
# PS1='${debian_chroot:+($debian_chroot)}\\h:\\w\\$ '
# umask 022

# You may uncomment the following lines if you want `ls' to be colorized:
# export LS_OPTIONS='--color=auto'
# eval "$(dircolors)"
# alias ls='ls $LS_OPTIONS'
# alias ll='ls $LS_OPTIONS -l'
'''
BASHRC_RED = '''# .bashrc

# User specific aliases and functions

alias rm='rm -i'
alias cp='cp -i'
alias mv='mv -i'

# Source global definitions
if [ -f /etc/bashrc ]; then
\t. /etc/bashrc
fi
'''
PROFILE = '''# ~/.profile: executed by Bourne-compatible login shells.

if [ "$BASH" ]; then
  if [ -f ~/.bashrc ]; then
    . ~/.bashrc
  fi
fi

mesg n 2> /dev/null || true
'''


NOISE = []


def noise(label, size):
    """Random bytes that are the same every time. Made once, then only cut at another place."""
    if not NOISE:
        NOISE.append(random.Random('noise').randbytes(1 << 18).decode('ascii', 'surrogateescape') * 2)
    start = int.from_bytes(hashlib.md5(label.encode('utf-8', 'surrogateescape'), usedforsecurity=False).digest()[:4]) % (1 << 18)
    return NOISE[0][start:start + min(max(0, size), 1 << 18)]


def elf(name, size=2048):
    """A program that looks real to "file" and "dd", but is only noise."""
    head = b'\x7fELF\x02\x01\x01' + bytes(9) + b'\x03\x00\x3e\x00\x01\x00\x00\x00' + bytes(4)
    head += b'\x40' + bytes(7) + hashlib.sha256(name.encode('utf-8', 'replace')).digest() + bytes(16)
    return head.decode('utf-8', 'surrogateescape') + noise(name, min(size, 200000) - len(head))
