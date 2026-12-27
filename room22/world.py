"""The fake company server.

Borealine Freight does not exist. Everything here is invented: the people,
the files, the passwords. A random seed, made once by "room22 init", picks
the names and numbers, so two installations never look the same. That
matters, because attackers recognise honeypots by their default values.
"""
import base64
import hashlib
import random
import time

from .disk import Disk, Node

COMPANY = 'Borealine Freight'
DOMAIN = 'borealine.internal'
KERNEL = '5.4.0-216-generic'
KERNEL_BUILD = '#236-Ubuntu SMP Fri Apr 11 19:53:21 UTC 2025'
RELEASE = 'Ubuntu 20.04.6 LTS'
BANNER = 'OpenSSH_8.2p1 Ubuntu-4ubuntu0.13'
PATH = '/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin'
DAY = 86400

CPUS = [
    ('Intel(R) Xeon(R) CPU E5-2680 v4 @ 2.40GHz', 'GenuineIntel', 6, 79, 1, '2394.454', '35840 KB'),
    ('Intel(R) Xeon(R) Silver 4214 CPU @ 2.20GHz', 'GenuineIntel', 6, 85, 7, '2194.843', '16896 KB'),
    ('Intel(R) Xeon(R) Gold 6130 CPU @ 2.10GHz', 'GenuineIntel', 6, 85, 4, '2095.078', '22528 KB'),
]
FLAGS = ('fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush mmx fxsr sse sse2 ss ht '
         'syscall nx pdpe1gb rdtscp lm constant_tsc rep_good nopl xtopology cpuid pni pclmulqdq ssse3 fma cx16 '
         'sse4_1 sse4_2 x2apic movbe popcnt aes xsave avx f16c rdrand hypervisor lahf_lm abm avx2 bmi1 bmi2')


class World:
    def __init__(self, seed, boot, commands=()):
        r = self.rng = random.Random('world:' + seed)
        self.host = '%s-%02d' % (r.choice(['backup', 'files', 'store', 'depot', 'archive']), r.randint(2, 9))
        self.people = r.sample(['petra', 'sami', 'elise', 'tomas', 'greta', 'hugo', 'noor', 'viktor', 'lina'], 2)
        self.net = '10.%d.%d.' % (r.randint(20, 90), r.randint(1, 60))
        self.ip = self.net + str(r.randint(11, 99))
        self.db_ip = self.net + str(r.randint(100, 180))
        self.mac = '52:54:00:%02x:%02x:%02x' % tuple(r.randint(0, 255) for _ in range(3))
        self.cpu = r.choice(CPUS)
        self.cores = r.choice([4, 8])
        self.mem_kb = r.choice([16, 32]) * 1024 * 1024 - r.randint(300000, 500000)
        self.disk_gb = r.choice([200, 400, 500])
        self.boot = boot
        self.uuid = '%08x-%04x-4%03x-a%03x-%012x' % (r.getrandbits(32), r.getrandbits(16), r.getrandbits(12),
                                                     r.getrandbits(12), r.getrandbits(48))
        self.secrets = {k: self._password() for k in ('db', 'ftp', 'portal')}
        self.disk = Disk()
        self._system()
        self._programs(commands)
        self._company()
        self.processes = self._processes()

    def _password(self):
        r = self.rng
        return ''.join(r.choice('abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(14))

    def _old(self, low=30, high=400):
        return int(self.boot - self.rng.randint(low * DAY, high * DAY))

    def file(self, path, text, **kw):
        kw.setdefault('mtime', self._old())
        self.disk.add(path, Node('f', text, **kw))

    def folder(self, path, **kw):
        kw.setdefault('mtime', self._old())
        self.disk.add(path, Node('d', **kw))

    # --- a normal Ubuntu -------------------------------------------------
    def _system(self):
        a, b = self.people
        self.disk.nodes['/'].mtime = self._old()
        for p in ('/boot', '/dev', '/etc', '/home', '/media', '/mnt', '/opt', '/proc', '/run', '/srv', '/sys',
                  '/usr/bin', '/usr/sbin', '/usr/local/bin', '/usr/local/sbin', '/usr/lib', '/usr/share',
                  '/var/log', '/var/spool/cron/crontabs', '/var/lib', '/var/www', '/dev/shm', '/snap/bin'):
            self.folder(p)
        self.folder('/root', mode=0o700)
        self.folder('/tmp', mode=0o1777)
        self.folder('/var/tmp', mode=0o1777)
        for link in ('bin', 'sbin', 'lib'):
            self.disk.add('/' + link, Node('l', 'usr/' + link, mtime=self._old()))
        self.disk.add('/lib64', Node('l', 'usr/lib', mtime=self._old()))
        for name in ('null', 'zero', 'random', 'urandom', 'tty'):
            self.disk.add('/dev/' + name, Node('c', '', mode=0o666, mtime=self.boot))

        self.file('/etc/hostname', self.host + '\n')
        self.file('/etc/hosts', f'127.0.0.1 localhost\n127.0.1.1 {self.host}.{DOMAIN} {self.host}\n'
                                f'{self.db_ip} db-01.{DOMAIN} db-01\n{self.net}5 portal.{DOMAIN} portal\n\n'
                                '::1     ip6-localhost ip6-loopback\nfe00::0 ip6-localnet\n')
        self.file('/etc/issue', RELEASE + ' \\n \\l\n\n')
        self.file('/etc/issue.net', RELEASE + '\n')
        self.file('/etc/debian_version', 'bullseye/sid\n')
        self.file('/etc/lsb-release', 'DISTRIB_ID=Ubuntu\nDISTRIB_RELEASE=20.04\nDISTRIB_CODENAME=focal\n'
                                      f'DISTRIB_DESCRIPTION="{RELEASE}"\n')
        self.file('/etc/os-release', 'NAME="Ubuntu"\nVERSION="20.04.6 LTS (Focal Fossa)"\nID=ubuntu\nID_LIKE=debian\n'
                                     f'PRETTY_NAME="{RELEASE}"\nVERSION_ID="20.04"\n'
                                     'HOME_URL="https://www.ubuntu.com/"\nSUPPORT_URL="https://help.ubuntu.com/"\n'
                                     'VERSION_CODENAME=focal\nUBUNTU_CODENAME=focal\n')
        self.file('/etc/resolv.conf', f'nameserver 127.0.0.53\noptions edns0 trust-ad\nsearch {DOMAIN}\n')
        self.file('/etc/shells', '# /etc/shells: valid login shells\n/bin/sh\n/bin/bash\n/usr/bin/bash\n/bin/rbash\n/bin/dash\n')
        self.file('/etc/hosts.deny', '# /etc/hosts.deny: list of hosts that are _not_ allowed to access the system.\n')
        self.file('/etc/hosts.allow', '# /etc/hosts.allow: list of hosts that are allowed to access the system.\n')
        self.file('/etc/rc.local', '#!/bin/sh -e\nexit 0\n', mode=0o755)
        self.file('/etc/profile', '# /etc/profile: system-wide .profile file for the Bourne shell\n')
        self.file('/etc/fstab', f'UUID={self.uuid} / ext4 defaults 0 1\n/swap.img none swap sw 0 0\n')
        self.file('/etc/ssh/sshd_config', 'Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin yes\n'
                                          'ChallengeResponseAuthentication no\nUsePAM yes\nX11Forwarding yes\nPrintMotd no\n'
                                          'AcceptEnv LANG LC_*\nSubsystem sftp /usr/lib/openssh/sftp-server\n')
        self.file('/etc/crontab', '# /etc/crontab: system-wide crontab\nSHELL=/bin/sh\n'
                                  'PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n\n'
                                  '17 *\t* * *\troot    cd / && run-parts --report /etc/cron.hourly\n'
                                  '25 6\t* * *\troot\ttest -x /usr/sbin/anacron || ( cd / && run-parts --report /etc/cron.daily )\n')
        for d in ('cron.d', 'cron.daily', 'cron.hourly', 'cron.weekly', 'cron.monthly', 'init.d', 'systemd/system'):
            self.folder('/etc/' + d)

        system = [('root', 0, '/root', '/bin/bash'), ('daemon', 1, '/usr/sbin', '/usr/sbin/nologin'),
                  ('bin', 2, '/bin', '/usr/sbin/nologin'), ('sys', 3, '/dev', '/usr/sbin/nologin'),
                  ('sync', 4, '/bin', '/bin/sync'), ('games', 5, '/usr/games', '/usr/sbin/nologin'),
                  ('man', 6, '/var/cache/man', '/usr/sbin/nologin'), ('mail', 8, '/var/mail', '/usr/sbin/nologin'),
                  ('www-data', 33, '/var/www', '/usr/sbin/nologin'), ('backup', 34, '/var/backups', '/usr/sbin/nologin'),
                  ('nobody', 65534, '/nonexistent', '/usr/sbin/nologin'),
                  ('syslog', 104, '/home/syslog', '/usr/sbin/nologin'), ('sshd', 112, '/run/sshd', '/usr/sbin/nologin'),
                  ('ubuntu', 1000, '/home/ubuntu', '/bin/bash'), (a, 1001, '/home/' + a, '/bin/bash'),
                  (b, 1002, '/home/' + b, '/bin/bash'), ('admin', 1003, '/home/admin', '/bin/bash'),
                  ('deploy', 1004, '/home/deploy', '/bin/bash')]
        self.users = {n: (uid, home) for n, uid, home, _ in system}
        self.file('/etc/passwd', ''.join(f'{n}:x:{u}:{u}:{n}:{h}:{s}\n' for n, u, h, s in system))
        self.file('/etc/group', ''.join(f'{n}:x:{u}:\n' for n, u, _, _ in system) + f'sudo:x:27:ubuntu,{a}\n')
        lines = []
        for n, uid, _, shell in system:
            lock = '*'
            if shell == '/bin/bash':
                raw = hashlib.sha512((self.uuid + n).encode()).digest() + hashlib.sha512(n.encode()).digest()
                lock = '$6$' + base64.b64encode(raw[:12], b'./').decode() + '$' + base64.b64encode(raw[:64], b'./').decode()[:86]
            lines.append(f'{n}:{lock}:{int(self._old() / DAY)}:0:99999:7:::\n')
        self.file('/etc/shadow', ''.join(lines), mode=0o640, gid=42)

        name, vendor, family, model, step, mhz, cache = self.cpu
        self.file('/proc/cpuinfo', ''.join(
            f'processor\t: {i}\nvendor_id\t: {vendor}\ncpu family\t: {family}\nmodel\t\t: {model}\nmodel name\t: {name}\n'
            f'stepping\t: {step}\nmicrocode\t: 0x1\ncpu MHz\t\t: {mhz}\ncache size\t: {cache}\nphysical id\t: {i}\nsiblings\t: 1\n'
            f'core id\t\t: 0\ncpu cores\t: 1\napicid\t\t: {i}\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 13\nwp\t\t: yes\n'
            f'flags\t\t: {FLAGS}\nbogomips\t: {float(mhz) * 2:.2f}\nclflush size\t: 64\n'
            'cache_alignment\t: 64\naddress sizes\t: 46 bits physical, 48 bits virtual\npower management:\n\n'
            for i in range(self.cores)), size=0, mode=0o444)
        self.file('/proc/meminfo', lambda: self.meminfo(), size=0, mode=0o444)
        self.file('/proc/uptime', lambda: '%.2f %.2f\n' % (time.time() - self.boot, (time.time() - self.boot) * self.cores * .97), size=0, mode=0o444)
        self.file('/proc/loadavg', '3.92 3.88 3.81 5/214 %d\n' % self.rng.randint(20000, 60000), size=0, mode=0o444)
        self.file('/proc/version', f'Linux version {KERNEL} (buildd@lcy02-amd64-031) (gcc version 9.4.0 '
                                   f'(Ubuntu 9.4.0-1ubuntu1~20.04.2)) {KERNEL_BUILD}\n', size=0, mode=0o444)
        mounts = ('sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\nproc /proc proc rw,nosuid,nodev,noexec,relatime 0 0\n'
                  'udev /dev devtmpfs rw,nosuid,noexec,relatime,mode=755 0 0\n/dev/vda1 / ext4 rw,relatime 0 0\n'
                  'tmpfs /dev/shm tmpfs rw,nosuid,nodev 0 0\n/dev/vdb1 /srv ext4 rw,relatime 0 0\n')
        self.file('/proc/mounts', mounts, size=0, mode=0o444)
        self.file('/proc/self/mounts', mounts, size=0, mode=0o444)
        self.file('/proc/1/mounts', mounts, size=0, mode=0o444)
        self.file('/etc/mtab', mounts)
        self.file('/var/run/utmp', '', size=1152)
        for log in ('auth.log', 'syslog', 'kern.log', 'dpkg.log', 'lastlog', 'wtmp', 'btmp'):
            self.file('/var/log/' + log, '', size=self.rng.randint(20000, 900000), mode=0o640, mtime=int(time.time()))

    def meminfo(self):
        t = self.mem_kb
        free, cached = int(t * .11), int(t * .46)
        return ''.join(f'{k + ":":<16}{v:>8} kB\n' for k, v in [
            ('MemTotal', t), ('MemFree', free), ('MemAvailable', int(t * .56)), ('Buffers', int(t * .02)),
            ('Cached', cached), ('SwapCached', 0), ('Active', int(t * .4)), ('Inactive', int(t * .3)),
            ('SwapTotal', 4194300), ('SwapFree', 4121852), ('Dirty', 312), ('Shmem', 2104)])

    def _programs(self, commands):
        for name, path in commands:
            self.disk.add(path, Node('f', lambda n=name: elf(n), mode=0o755, size=self.rng.randint(22000, 180000),
                                     mtime=self._old(200, 900), cmd=name))

    # --- the invented company, with bait ---------------------------------
    def _company(self):
        a, b = self.people
        s = self.secrets
        bait = dict(tag='bait')
        self.file('/root/.bashrc', '# ~/.bashrc: executed by bash(1) for non-login shells.\n[ -z "$PS1" ] && return\n')
        self.file('/root/.profile', '# ~/.profile: executed by Bourne-compatible login shells.\nmesg n 2> /dev/null || true\n')
        self.folder('/root/.ssh', mode=0o700)
        self.file('/root/.ssh/authorized_keys', '', mode=0o600)
        self.file('/root/.bash_history', f'df -h\nls -la /srv/backup\n/usr/local/bin/nightly-backup.sh\ntail -50 /var/log/syslog\n'
                                         f"mysqldump -h db-01 -u backup -p'{s['db']}' freight > /srv/backup/freight.sql\n"
                                         f'systemctl restart cron\nnano /root/notes.txt\nexit\n', mode=0o600, **bait)
        self.file('/root/notes.txt', f'- nightly backup runs at 02:30, check /srv/backup in the morning\n'
                                     f'- {a} still needs access to the customs portal\n- DO NOT reboot, db mount is by hand\n'
                                     f'- ftp partner account: borealine / {s["ftp"]}\n', mode=0o600, **bait)
        self.folder('/opt/borealine')
        self.file('/opt/borealine/.env', f'APP_NAME=customs-portal\nDB_HOST={self.db_ip}\nDB_USER=portal\nDB_PASS={s["portal"]}\n',
                  mode=0o640, **bait)
        self.file('/usr/local/bin/nightly-backup.sh', '#!/bin/bash\n# Borealine nightly backup\nset -e\n'
                  'D=$(date +%F)\ntar czf /srv/backup/files-$D.tar.gz /srv/files\nfind /srv/backup -mtime +14 -delete\n', mode=0o755)
        self.file('/etc/cron.d/backup', '30 2 * * * root /usr/local/bin/nightly-backup.sh\n')
        now = int(time.time())
        for i in range(1, 6):
            day = now - now % DAY - (i - 1) * DAY + 2 * 3600 + 1920
            self.file('/srv/backup/files-%s.tar.gz' % time.strftime('%F', time.gmtime(day)), '\x1f\x8b\x08',
                      size=self.rng.randint(3, 9) * 10 ** 9 + self.rng.randint(0, 10 ** 8), mtime=day, **bait)
        self.file('/srv/backup/freight.sql', '-- MySQL dump 10.13  Distrib 8.0.36\n-- Host: db-01    Database: freight\n',
                  size=self.rng.randint(80, 400) * 10 ** 6, **bait)
        for name in ('invoices', 'customs', 'drivers'):
            self.folder('/srv/files/' + name)
        self.file('/srv/files/drivers/rota.csv', 'week,truck,route\n31,T-04,north\n31,T-07,harbour\n32,T-04,harbour\n')
        self.file('/var/www/html/index.html', f'<html><head><title>{COMPANY}</title></head><body><h1>Customs portal</h1></body></html>\n')
        for who in ('ubuntu', 'admin', 'deploy', a, b):
            uid = self.users[who][0]
            self.folder('/home/' + who, uid=uid, gid=uid)
            self.file(f'/home/{who}/.bashrc', '# ~/.bashrc\n', uid=uid, gid=uid)
        self.folder(f'/home/{a}/.ssh', mode=0o700, uid=1001, gid=1001)
        self.file(f'/home/{a}/todo.md', '- renew certificate\n- ask about the new scanner\n', uid=1001, gid=1001)
        # A fake rival: many bots look for other miners first and kill them.
        self.file('/tmp/.x/kdevtmpfsi', lambda: elf('kdevtmpfsi'), mode=0o755, size=2166704, **bait)

    def _processes(self):
        r, day = self.rng, time.strftime('%b%d', time.gmtime(self.boot))
        rows = [('root', 1, 0.0, 0.1, 168860, 12940, '?', 'Ss', '/sbin/init'), ('root', 2, 0.0, 0.0, 0, 0, '?', 'S', '[kthreadd]'),
                ('root', 9, 0.0, 0.0, 0, 0, '?', 'S', '[ksoftirqd/0]'), ('root', 10, 0.0, 0.0, 0, 0, '?', 'I', '[rcu_sched]')]
        pid = r.randint(380, 420)
        for user, mem, cmd in [('root', 34212, '/lib/systemd/systemd-journald'), ('root', 6040, '/lib/systemd/systemd-udevd'),
                               ('systemd+', 12368, '/lib/systemd/systemd-resolved'), ('syslog', 5108, '/usr/sbin/rsyslogd -n -iNONE'),
                               ('root', 2920, '/usr/sbin/cron -f'), ('root', 7412, 'sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups'),
                               ('root', 1540, 'nginx: master process /usr/sbin/nginx'), ('www-data', 5320, 'nginx: worker process')]:
            pid += r.randint(4, 90)
            rows.append((user, pid, 0.0, round(mem * 100 / self.mem_kb, 1), mem * 9, mem, '?', 'Ss', cmd))
        self.rival = r.randint(9000, 20000)
        rows.append(('www-data', self.rival, 389.0, 14.6, 2441336, 2388200, '?', 'Ssl', '/tmp/.x/kdevtmpfsi'))
        return [dict(zip(('user', 'pid', 'cpu', 'mem', 'vsz', 'rss', 'tty', 'stat', 'cmd'), x), start=day) for x in rows]


def elf(name):
    """A program that looks real to "file" and "dd", but is only noise."""
    head = b'\x7fELF\x02\x01\x01' + bytes(9) + b'\x03\x00\x3e\x00\x01\x00\x00\x00' + bytes(4)
    head += b'\x40' + bytes(7) + hashlib.sha256(name.encode()).digest() + bytes(16)
    noise = random.Random(name).randbytes(2048)
    return (head + noise).decode('utf-8', 'surrogateescape')
