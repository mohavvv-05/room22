"""The device behind the Telnet door: the router of a small branch office.

Nobody runs Telnet on a good server, but many routers and cameras still do,
and that is what the programs on port 23 look for. So they find one: a command
line with "enable", "show running-config" and "configure terminal", and behind
"sh" a tiny Linux with BusyBox, as such devices have.

There is no way from here to the servers of the company. The branch has its
own network, and for this machine the servers do not exist (see Alone). The
model, the software and the network are invented.
"""
import random
import re
import time

from . import network                     # as a whole: the two files need each other
from .commands import COMMANDS, options
from .company import DAY, DOMAIN, NAME, mark
from .disk import Disk
from .living import load, make_proc, traffic
from .node import DiskError, Node
from .parse import Incomplete, ShellSyntax
from .shell import IO, HangUp, Leave, Screen, Shell
from .systems import ROUTER
from .world import World, elf

MODEL, SOFTWARE = 'BG-2410', '4.2.11'
BUILT = 1710145457                       # when this software was made: all its files have that date
APPLETS = {
    '/bin': 'ash cat chmod chown cp date dd df echo egrep false fgrep grep gunzip gzip hostname kill ln login ls mkdir mknod mktemp more mount mv netstat pidof ping ps pwd rm rmdir sed sh sleep stat sync tar touch true umount uname vi zcat',
    '/sbin': 'halt ifconfig init ip lsmod poweroff reboot route',
    '/usr/bin': '[ awk basename clear cut dirname du env expr find free ftpget head hexdump id killall logger logread md5sum nc nohup nslookup printf readlink seq sha256sum sort strings su tail tee telnet test tftp time timeout tr traceroute tty uniq uptime wc wget which who whoami xargs yes',
}
HAS = sorted({n for names in APPLETS.values() for n in names.split()} | {'busybox', 'telnetd', 'syslogd', 'klogd', 'udhcpc', 'httpd', 'crond'})
SHELLS = {'sh', 'ash', 'bash', 'shell', 'linuxshell', 'linux', 'start-shell', 'busybox', 'su'}
SMALL = ('fpu vme de pse tsc msr pae mce cx8 apic sep mtrr pge mca cmov pat pse36 clflush dts acpi mmx fxsr sse sse2 ss ht tm pbe syscall nx rdtscp lm constant_tsc arch_perfmon pebs bts rep_good nopl xtopology '
         'nonstop_tsc cpuid aperfmperf tsc_known_freq pni pclmulqdq dtes64 monitor ds_cpl vmx est tm2 ssse3 cx16 xtpr pdcm sse4_1 sse4_2 movbe popcnt tsc_deadline_timer rdrand lahf_lm 3dnowprefetch epb tpr_shadow vnmi '
         'flexpriority ept vpid tsc_adjust smep erms dtherm ida arat')


class Alone:
    """The company, seen from the branch: the servers are not there."""
    facts, people = {}, []

    def __init__(self, company, net):
        self._co, self.net = company, net

    def __getattr__(self, name):
        return getattr(self._co, name)

    def role_of(self, name):
        return None


def translated(old, words):
    """The text of a server file, with other words."""
    def text(sh=None):
        out = old(sh) if callable(old) else old
        for a, b in words:
            out = re.sub(a, b, out)
        return out
    return text


class Router(World):
    """One small machine. World() would build a whole server, so this one builds itself."""
    busybox = 'BusyBox %s multi-call binary.' % ROUTER.busybox

    def __init__(self, company):
        r = self.rng = random.Random('router:' + company.seed)
        self.number = r.randint(11, 58)
        self.net = '192.168.%d.' % self.number
        self.phones, self.cameras = '192.168.%d.' % (self.number + 100), '192.168.%d.' % (self.number + 150)
        self.co, self.role, self.system = Alone(company, self.net), 'router', ROUTER
        self.host = self.label = 'br%d-gw' % self.number
        self.box = {'name': 'router', 'ip': self.net + '1', 'cmd': 'init', 'image': ''}
        self.ip, self.wan = self.net + '1', company.public or '198.51.100.24'
        self.mac = '00:e0:4c:%02x:%02x:%02x' % tuple(r.randint(0, 250) for _ in range(3))
        self.serial = 'BG24%02d%05d' % (r.randint(20, 24), r.randint(1000, 90000))
        self.cpu, self.cores, self.mem_kb, self.disk_gb = ('Intel(R) Celeron(R) CPU  J1900  @ 1.99GHz', 'GenuineIntel', 6, 55, 9, '1993.600', '1024 KB'), 4, 1998420, 1
        self.uuid = '%08x-%04x-4%03x-a%03x-%012x' % (r.getrandbits(32), r.getrandbits(16), r.getrandbits(12), r.getrandbits(12), r.getrandbits(48))
        self.boot = int(company.boot - r.randint(20, 90) * DAY - r.randint(0, DAY))
        self.flags, self.busy, self.flow, self.gpu, self.main_unit = SMALL, .16, 61000, None, ''
        self.rival = self.nightly = None
        self.paths, self.chatter, self.boxes, self.timers, self.packages, self.services, self.past, self.people = [], [], [], [], {}, {}, {}, []
        self.modules = ['nf_conntrack', 'nf_nat', 'iptable_nat', 'iptable_filter', 'ip_tables', 'x_tables', 'xfrm_user', 'esp4', '8021q', 'bridge', 'stp', 'llc', 'r8169', 'igb', 'tun']
        self.installed, self.fresh = BUILT, True
        self.mounts = [('/dev/root', '/', 'squashfs', 'ro,relatime'), ('proc', '/proc', 'proc', 'rw,nosuid,nodev,noexec,relatime'), ('sysfs', '/sys', 'sysfs', 'rw,nosuid,nodev,noexec,relatime'),
                       ('tmpfs', '/tmp', 'tmpfs', 'rw,nosuid,nodev,relatime'), ('tmpfs', '/var', 'tmpfs', 'rw,nosuid,nodev,relatime'), ('tmpfs', '/dev', 'tmpfs', 'rw,relatime,size=512k,mode=755'),
                       ('devpts', '/dev/pts', 'devpts', 'rw,relatime,gid=5,mode=620,ptmxmode=000'), ('/dev/mtdblock5', '/flash', 'jffs2', 'rw,relatime')]
        self.banner = '\n%s - Branch %d\nAuthorized staff only. Sessions on this device are recorded.\n\n' % (NAME, self.number)
        card = lambda n: '%s:%02x:%02x:%02x' % ('00:15:65' if n < 3 else '3c:ef:8c' if n < 7 else '6c:4b:90', *(r.randint(0, 250) for _ in range(3)))
        # name, address, card, port, network
        self.clients = [('phone-%d' % i, self.phones + str(20 + i), card(0), 1, 10) for i in (1, 2, 3)] + [('recorder', self.cameras + '10', card(4), 2, 30)] + \
            [('cam-%d' % i, self.cameras + str(20 + i), card(4), 2, 30) for i in (1, 2, 3, 4)] + [(n, self.net + str(a), card(9), 1, 1) for n, a in (('printer', 9), ('frontdesk', 41), ('dispatch', 42))]
        self.neighbours = [(ip, mac) for _, ip, mac, _, _ in self.clients[::2]]
        self._users()
        self.disk = Disk()
        self._disk()
        self._running()
        make_proc(self)
        self._kernel()
        self.disk.open = ('/tmp', '/var', '/dev', '/flash', '/proc', '/sys')      # the rest is a read-only picture, like on such devices

    def _old(self, low=None, high=None):
        return BUILT

    # --- who is here --------------------------------------------------------
    def _users(self):
        self.rows = [(n, 0 if n != 'nobody' else 65534, '/root' if n != 'nobody' else '/var', '/bin/clish' if n != 'nobody' else '/bin/false') for n in ('root', 'admin', 'super', 'support', 'user', 'guest', 'nobody')]
        self.users = {n: (uid, home) for n, uid, home, _ in self.rows}
        self.all_groups = [(0, 'root'), (65534, 'nogroup')]
        self.first = {n: uid for n, uid, _, _ in self.rows}
        self.groups = {n: [(uid, 'root' if not uid else 'nogroup')] for n, uid, _, _ in self.rows}

    # --- what is on the flash -------------------------------------------------
    def _disk(self):
        f = self.file
        for p in ('/bin', '/sbin', '/usr/bin', '/usr/sbin', '/usr/share/udhcpc', '/etc/init.d', '/etc/config', '/lib/modules/%s' % ROUTER.kernel, '/dev/pts', '/dev/shm', '/proc', '/sys', '/mnt', '/root', '/flash', '/www', '/tmp',
                  '/var/run', '/var/log', '/var/tmp', '/var/lock', '/var/lib/dhcp'):
            self.folder(p)
        for p, when in (('/', BUILT), ('/proc', self.boot), ('/sys', self.boot), ('/dev', self.boot), ('/var', self.boot), ('/var/run', self.boot + 9), ('/var/log', self.boot + 3), ('/flash', self.boot + 40 * DAY)):
            self.disk.nodes[p].mtime = int(when)
            self.disk.nodes[p].mode = 0o555 if p in ('/proc', '/sys') else 0o755
        for p in ('/tmp', '/dev/shm', '/var/tmp'):
            self.disk.nodes[p].mode, self.disk.nodes[p].mtime = 0o1777, int(time.time()) - 900
        self.file('/bin/busybox', lambda: elf('/bin/busybox', 1029600), size=1029600, mode=0o755)
        self.disk.nodes['/bin/busybox'].cmd = 'on the router'
        for folder, names in APPLETS.items():
            for name in names.split():
                self.link('%s/%s' % (folder, name), '/bin/busybox' if folder != '/bin' else 'busybox')
        for path, size in (('/bin/clish', 214880), ('/usr/sbin/cfgd', 148312), ('/usr/sbin/dnsmasq', 236408), ('/usr/sbin/charon', 612240), ('/usr/sbin/snmpd', 98112), ('/lib/ld-musl-x86_64.so.1', 625384)):
            self.program(path, size)
        self.program('/usr/sbin/iptables', 92120)
        self.disk.nodes['/usr/sbin/iptables'].cmd = 'iptables'
        self.link('/linuxrc', 'bin/busybox')
        self.link('/lib/libc.so', 'ld-musl-x86_64.so.1')
        f('/etc/passwd', ''.join('%s:x:%d:%d:%s:%s:%s\n' % (n, uid, uid, n, home, shell) for n, uid, home, shell in self.rows))
        f('/etc/group', ''.join('%s:x:%d:\n' % (n, gid) for gid, n in self.all_groups))
        f('/etc/shadow', ''.join('%s:%s:19793:0:99999:7:::\n' % (n, '$1$%s$%s' % (self.noise('salt' + n, 1)[:8].replace('+', '.'), self.noise('hash' + n, 1)[:22].replace('+', '.')) if n != 'nobody' else '*') for n, *_ in self.rows), mode=0o600)
        f('/etc/hostname', self.host + '\n')
        f('/etc/hosts', '127.0.0.1\tlocalhost\n%s\t%s\n' % (self.ip, self.host))
        f('/etc/resolv.conf', 'nameserver 9.9.9.9\nnameserver 1.1.1.1\n')
        f('/etc/version', '%s %s (%s)\n' % (MODEL, SOFTWARE, time.strftime('%Y%m%d', time.gmtime(BUILT))))
        f('/etc/shells', '/bin/sh\n/bin/ash\n/bin/clish\n')
        f('/etc/profile', 'export PATH=/bin:/sbin:/usr/bin:/usr/sbin\nexport HOME=/root\n')
        f('/etc/inittab', '::sysinit:/etc/init.d/rcS\n::respawn:/usr/sbin/cfgd -f /flash/startup.conf\n::respawn:/usr/sbin/telnetd -F -l /bin/login\nttyS0::askfirst:/bin/clish\n::shutdown:/bin/umount -a -r\n')
        f('/etc/init.d/rcS', '#!/bin/sh\nmount -t proc proc /proc\nmount -t sysfs sysfs /sys\nmount -t tmpfs tmpfs /tmp\nmount -t tmpfs tmpfs /var\nmkdir -p /var/run /var/log /var/tmp /var/lock\n'
          'mount -t jffs2 /dev/mtdblock5 /flash\nhostname -F /etc/hostname\nsyslogd -C64\nklogd\n', mode=0o755)
        f('/flash/startup.conf', self._config(), mode=0o600, mtime=int(self.boot) + 40 * DAY)
        f('/flash/serial', self.serial + '\n')
        self.link('/etc/config/startup.conf', '/flash/startup.conf')
        f('/www/index.html', '<html><head><title>%s</title></head><body><form method="post" action="/login.cgi"><h1>%s</h1><input name="user"><input name="password" type="password"><input type="submit"></form></body></html>\n' % (self.host, MODEL))
        self.file('/var/log/messages', lambda sh=None: self.log(sh.now() if sh else time.time()), tag='live', mtime=0)
        f('/var/etc/dnsmasq.conf', 'domain-needed\nbogus-priv\ninterface=br0\ninterface=br0.10\ndhcp-range=%s40,%s199,24h\ndhcp-range=%s20,%s99,24h\nserver=9.9.9.9\n' % (self.net, self.net, self.phones, self.phones), mtime=int(self.boot) + 5)
        f('/var/etc/snmpd.conf', 'rocommunity public\nsyslocation Branch %d\n' % self.number, mtime=int(self.boot) + 5)
        f('/var/run/udhcpc.pid', '571\n', mtime=int(self.boot) + 5)
        for name in ('null', 'zero', 'random', 'urandom', 'tty', 'full', 'console', 'ptmx', 'ttyS0'):
            self.disk.add('/dev/' + name, Node('c', '', mode=0o666 if name != 'ttyS0' else 0o600, mtime=self.boot))
        for i in range(6):
            self.disk.add('/dev/mtd%d' % i, Node('c', '', mode=0o600, mtime=self.boot))
            self.disk.add('/dev/mtdblock%d' % i, Node('b', '', mode=0o600, mtime=self.boot))

    def _config(self):
        day = time.strftime('%H:%M:%S UTC %a %b %-d %Y', time.gmtime(self.boot + 40 * DAY))
        secret = lambda who: '$1$%s$%s' % (self.noise('s' + who, 1)[:4].replace('+', '.'), self.noise('h' + who, 1)[:22].replace('+', '.'))
        pool = lambda name, net: 'ip dhcp pool %s\n network %s0 255.255.255.0\n default-router %s1\n dns-server %s1\n!\n' % (name, net, net, net)
        return ('!\n! Last configuration change at %s by netadmin\n!\nversion %s\nservice timestamps log datetime\nhostname %s\n!\nenable secret 5 %s\n!\nusername admin privilege 15 secret 5 %s\n'
                'username netadmin privilege 15 password 0 %s\n!\nip domain-name %s\nip name-server 9.9.9.9\n!\n' % (day, SOFTWARE[:3], self.host, secret('enable'), secret('admin'), mark('router'), DOMAIN)
                + pool('OFFICE', self.net) + pool('PHONES', self.phones)
                + 'vlan 10\n name phones\n!\nvlan 30\n name cameras\n!\ncrypto ikev2 keyring HQ\n peer vpn.%s\n pre-shared-key %s\n!\n' % (DOMAIN, mark('tunnel'))
                + 'interface GigabitEthernet0/0\n description uplink\n ip address dhcp\n ip nat outside\n!\ninterface GigabitEthernet0/1\n description office switch\n switchport mode trunk\n!\n'
                  'interface GigabitEthernet0/2\n description camera recorder\n switchport access vlan 30\n!\ninterface GigabitEthernet0/3\n shutdown\n!\n'
                + ''.join('interface Vlan%d\n ip address %s1 255.255.255.0\n ip nat inside\n!\n' % (n, net) for n, net in ((1, self.net), (10, self.phones), (30, self.cameras)))
                + 'ip nat inside source list 1 interface GigabitEthernet0/0 overload\naccess-list 1 permit 192.168.0.0 0.0.255.255\n!\nsnmp-server community public RO\nsnmp-server location Branch %d\nntp server pool.ntp.org\n!\n'
                  'line con 0\n login local\nline vty 0 4\n login local\n transport input telnet\n!\nend\n' % self.number)

    def log(self, now):
        """The last lines of the system log: always fresh, always the same for the same minute."""
        out, r = [], random.Random('%s %d' % (self.serial, now // 3600))
        for i in range(24, 0, -1):
            t = now - now % 600 - i * 600 + r.randint(0, 500)
            name, ip, mac, port, _ = r.choice(self.clients)
            out.append('%s %s %s\n' % (time.strftime('%b %e %H:%M:%S', time.gmtime(t)), self.host, r.choice([
                'daemon.info dnsmasq-dhcp[612]: DHCPACK(br0) %s %s %s' % (ip, mac, name), 'daemon.info dnsmasq-dhcp[612]: DHCPREQUEST(br0) %s %s' % (ip, mac), 'daemon.info charon[655]: sending keep alive to vpn.%s' % DOMAIN,
                'user.notice cfgd[498]: configuration saved', 'daemon.info udhcpc[571]: lease of %s obtained, lease time 86400' % self.wan, 'kern.info kernel: br0: port %d(eth%d) entered forwarding state' % (port, port)])))
        return ''.join(out)

    # --- what runs ------------------------------------------------------------
    def _running(self):
        rows, self.ports = [], []

        def add(pid, cmd, kb, stat='S', ppid=1):
            rows.append(dict(user='root', pid=pid, ppid=ppid, cpu=0.0, mem=round(kb * 100 / self.mem_kb / 2, 1), vsz=kb, rss=kb // 2, tty='?', stat=stat, start=time.strftime('%b%d', time.gmtime(self.boot)), cmd=cmd, unit=None, t=self.boot + pid // 40))
        add(1, 'init', 1560, ppid=0)
        for i, name in enumerate(('kthreadd', 'rcu_gp', 'rcu_par_gp', 'kworker/0:0H', 'mm_percpu_wq', 'ksoftirqd/0', 'rcu_sched', 'migration/0', 'cpuhp/0', 'cpuhp/1', 'migration/1', 'ksoftirqd/1', 'cpuhp/2', 'migration/2', 'ksoftirqd/2', 'cpuhp/3',
                                  'migration/3', 'ksoftirqd/3', 'kdevtmpfs', 'netns', 'oom_reaper', 'writeback', 'kblockd', 'kswapd0', 'mtdblock0', 'mtdblock5', 'jffs2_gcd_mtd5')):
            add(2 + i + i // 4, '[%s]' % name, 0, 'SW' if '/0:' not in name else 'SW<', 0 if not i else 2)
        for pid, cmd, kb, *ports in ((431, 'syslogd -C64', 1560), (433, 'klogd', 1560), (498, '/usr/sbin/cfgd -f /flash/startup.conf', 3204), (571, 'udhcpc -i eth0 -p /var/run/udhcpc.pid -b', 1560),
                                     (612, '/usr/sbin/dnsmasq -C /var/etc/dnsmasq.conf', 1388, ('udp', '0.0.0.0', 67), ('udp', self.ip, 53), ('tcp', self.ip, 53)), (655, '/usr/sbin/charon --use-syslog', 6120, ('udp', '0.0.0.0', 500), ('udp', '0.0.0.0', 4500)),
                                     (689, '/usr/sbin/snmpd -c /var/etc/snmpd.conf', 2916, ('udp', self.ip, 161)), (702, 'httpd -p %s:80 -h /www' % self.ip, 1560, ('tcp', self.ip, 80)), (717, 'telnetd -F -l /bin/login', 1560, ('tcp', '0.0.0.0', 23)),
                                     (731, '/bin/clish', 2104)):
            add(pid, cmd, kb)
            self.ports += [(kind, addr, port, cmd.split()[0].rsplit('/', 1)[-1], pid) for kind, addr, port in ports]
        self.processes = rows
        self.by_pid = {p['pid']: p for p in rows}
        self.top_pid = 9000 + self.rng.randint(0, 9000)

    def _kernel(self):
        """What make_proc() said about a server, and is not true here."""
        def fixed(path, text):
            self.file(path, text, size=0, mode=0o444, mtime=int(time.time()))
        parts = [('u-boot', 0x80000), ('env', 0x20000), ('kernel', 0x500000), ('rootfs', 0x3000000), ('backup', 0x3500000), ('flash', 0x1000000)]
        fixed('/proc/mtd', 'dev:    size   erasesize  name\n' + ''.join('mtd%d: %08x 00020000 "%s"\n' % (i, size, name) for i, (name, size) in enumerate(parts)))
        fixed('/proc/partitions', 'major minor  #blocks  name\n\n' + ''.join('  31 %8d %10d mtdblock%d\n' % (i, size // 1024, i) for i, (_, size) in enumerate(parts)))
        fixed('/proc/swaps', 'Filename\t\t\t\tType\t\tSize\t\tUsed\t\tPriority\n')
        fixed('/proc/cmdline', 'console=ttyS0,115200 root=/dev/mtdblock3 rootfstype=squashfs ro quiet\n')
        fixed('/proc/filesystems', 'nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tdevtmpfs\nnodev\tpipefs\nnodev\tdevpts\n\tsquashfs\nnodev\tjffs2\n')
        fixed('/proc/sys/net/ipv4/ip_forward', '1\n')
        self.file('/proc/net/dev', lambda sh=None: self.counters(sh.now() if sh else time.time()), size=0, mode=0o444, tag='live', mtime=int(time.time()))
        for k, v in {'product_name': MODEL, 'sys_vendor': 'BG Networks', 'bios_version': '5.6.5', 'bios_vendor': 'American Megatrends Inc.', 'chassis_vendor': 'BG Networks'}.items():
            fixed('/sys/class/dmi/id/' + k, v + '\n')
        for name, _, mac, _, _ in self.cards():
            fixed('/sys/class/net/%s/address' % name, mac + '\n')
        for path in [p for p in self.disk.nodes if p.startswith(('/sys/block/vd', '/proc/sys/kernel/yama', '/sys/module/kvm', '/proc/fs/ext4', '/proc/fs/jbd2'))]:
            del self.disk.nodes[path]
            self.disk.names[path.rsplit('/', 1)[0]].discard(path.rsplit('/', 1)[1])

        fixed('/proc/ioports', '0000-0cf7 : PCI Bus 0000:00\n  0000-001f : dma1\n  0020-0021 : pic1\n  0040-0043 : timer0\n  0070-0077 : rtc0\n  0080-008f : dma page reg\n  00f0-00ff : fpu\n  02f8-02ff : serial\n  03f8-03ff : serial\n0d00-ffff : PCI Bus 0000:00\n'
              + ''.join('  %x000-%x01f : 0000:0%d:00.0\n' % (14 - i, 14 - i, i + 1) for i in range(3, -1, -1)))
        fixed('/proc/net/unix', 'Num       RefCount Protocol Flags    Type St Inode Path\n' + ''.join('0000000000000000: 00000002 00000000 %s %s 01 %d %s\n' % (f, k, 2100 + 17 * i, p) for i, (f, k, p) in enumerate((('00000000', '0002', '/dev/log'), ('00010000', '0001', '/var/run/clid.sock'), ('00000000', '0002', '')))))
        for path, words in {'/proc/misc': [(r'(?m)^.*\b(kvm|btrfs-control|udmabuf|vhost\S*|vga_arbiter|hpet|mcelog)\n', '')], '/proc/interrupts': [(r'virtio0-config', 'eth0'), (r'virtio0-input\.0', 'eth1'), (r'virtio0-output\.0', 'eth2'), (r'virtio1-config', 'eth3'), (r'virtio\d-\S+', 'ahci'), ('  i8042', '  ttyS0')], '/proc/slabinfo': [(r'(?m)^kvm_.*\n', ''), (r'(?m)^ext4_(\w+?)( *) ', lambda m: ('squashfs_inode_cache' if 'inode' in m[1] else 'jffs2_' + m[1][:12]).ljust(len(m[0]) - 1) + ' ')],
                            '/proc/diskstats': [(r'(?m)^ *\d+ +0 vda .*\n', ''), (r'(?m)^ *\d+ +(\d) vd[ab]\d? ', lambda m: '  31       %d mtdblock%d ' % ((int(m[1]) + 2,) * 2)), (r'(?m)^.*\bvd[ab].*\n', '')]}.items():
            node = self.disk.nodes.get(path)
            if node:
                node.data = translated(node.data, words)

    def cards(self):
        """[(name, state, mac, [addresses], mtu)], for "ip" and "ifconfig"."""
        mac = lambda i: self.mac[:-2] + '%02x' % (int(self.mac[-2:], 16) + i)
        return [('lo', 'UNKNOWN', '00:00:00:00:00:00', ['127.0.0.1/8'], 65536), ('eth0', 'UP', mac(0), [self.wan + '/24'], 1500), ('eth1', 'UP', mac(1), [], 1500), ('eth2', 'UP', mac(2), [], 1500), ('eth3', 'DOWN', mac(3), [], 1500),
                ('br0', 'UP', mac(1), [self.net + '1/24'], 1500), ('br0.10', 'UP', mac(1), [self.phones + '1/24'], 1500), ('br0.30', 'UP', mac(2), [self.cameras + '1/24'], 1500)]

    def flow_of(self, name, now):
        part = {'lo': .001, 'eth0': 1, 'eth1': .8, 'eth2': .5, 'eth3': 0, 'br0': .7, 'br0.10': .05, 'br0.30': .5}[name]
        rx, rp, tx, tp = (int(n * part) for n in traffic(self, now))
        return (rx, rp, tx, tp) if name == 'eth0' else (tx, tp, rx, rp)

    def counters(self, now):
        return ('Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n'
                + ''.join('%6s: %7d %7d    0    0    0     0          0         0 %8d %7d    0    0    0     0       0          0\n' % (n, *self.flow_of(n, now)) for n, *_ in self.cards()))


# --- the tiny Linux ------------------------------------------------------------------
# BusyBox says the same things as the big tools in other words (compared with a real one).
WORDS = [(re.compile(a, re.M), b) for a, b in [
    (r"^(cat|md5sum|sha256sum|sort|cut|sed|awk|uniq|hexdump|strings|more|tee|dd): (?:cannot open |failed to open |can't open |can't read )?[‘']?([^\s:'’]+)['’]?(?: for reading)?: (No such file.*|Permission denied)", r"\1: can't open '\2': \3"),
    (r'^cat: \S+: Is a directory', 'cat: read error: Is a directory'),
    (r"^ls: cannot (?:access|open directory) [‘']?([^'’\n]+)['’]?: ", r'ls: \1: '),
    (r"^(head|tail|wc|grep|touch|chmod|chown|du|stat): (?:cannot (?:open|touch|access|stat|statx) )?[‘']([^'’\n]+)['’](?: for reading)?: ", r'\1: \2: '),
    (r"^mv: cannot stat [‘']([^'’\n]+)['’]: ", r"mv: can't rename '\1': "),
    (r"^rm: cannot remove [‘']([^'’\n]+)['’]: Is a directory", r"rm: '\1' is a directory"),
    (r"^(\w+): cannot (stat|remove|create directory|create|open|unlink) [‘']([^'’\n]+)['’](?: for writing)?: ", r"\1: can't \2 '\3': "),
    (r"^(\w+): failed to (create|remove|preserve)[^‘'\n]*[‘']([^'’\n]+)['’]: ", r"\1: can't \2 '\3': "),
    (r'^(\w+): cannot execute binary file: Exec format error', r'\1: Exec format error'),
    (r"\nTry '\w+ --help' for more information\.", ''),
    (r'^(\d+) bytes copied, .*$', r'\1 bytes (\1B) copied, 0.000081 seconds, 626.9KB/s'),
]]
ASH = [(re.compile(a, re.M), b) for a, b in [
    (r"^(\S+: (?:line \d+: )?)cd: (?!can't)(.+): (No such file or directory|Not a directory|Permission denied)$", r"\1cd: can't cd to \2: \3"),
    (r"^(\S+: (?:line \d+: )?)syntax error near unexpected token [`']([^']+)'", r'\1syntax error: unexpected "\2"'),
    (r'^(\S+: (?:line \d+: )?)(\S+): cannot execute binary file: Exec format error$', r'\2: line 1: syntax error: unexpected "("'),
    (r'^bash: ', 'sh: '),
    (r'^-bash: ', 'sh: '),
]]


def reword(text, rules):
    for pattern, new in rules:
        text = pattern.sub(new, text)
    return text


class Thin:
    """The error stream of an applet."""

    def __init__(self, to):
        self.to = to

    def write(self, text):
        self.to.write(reword(text, WORDS))


class Terse(Screen):
    """The error stream of ash, with its own words for the shell's mistakes."""

    def write(self, text):
        text = reword(text, ASH)
        m = re.match(r'(\S+: (?:line \d+: )?)([^\s:]+): (Read-only file system|No such file or directory|Is a directory|Permission denied)\n$', text)
        if m and m[1].startswith('sh: ') and m[3] != 'Permission denied':
            sh = self.shell
            there = sh.layer.raw(sh.path(m[2]).rpartition('/')[0] or '/') is not None
            text = m[1] + ("can't open %s: no such file\n" % m[2] if m[3][0] == 'N' and there else "can't create %s: %s\n" % (m[2], 'nonexistent directory' if m[3][0] == 'N' else m[3]))
        Screen.write(self, text)


INSIDE = '. : [ [[ alias bg break cd command continue echo eval exec exit export false fg getopts hash help history jobs kill let local printf pwd read readonly return set shift source test times trap true type ulimit umask unalias unset wait'.split()


def inside(sh, args, io):
    io.out('Built-in commands:\n------------------\n' + wrap(' '.join(INSIDE)))


class Ash(Shell):
    """The shell of BusyBox."""
    who = 'sh'

    def __init__(self, world, layer, user='root', event=None, tty=False, came_from=('192.0.2.1', 40022), guest=None, above=None):
        super().__init__(world, layer, user, event, tty, came_from, guest, above)
        self.vars = {'PATH': '/bin:/sbin:/usr/bin:/usr/sbin', 'HOME': self.home, 'USER': self.user, 'LOGNAME': self.user, 'SHELL': '/bin/sh', 'PWD': self.cwd, 'SHLVL': '1', 'IFS': ' \t\n', 'PS1': '\\w # ', **({'TERM': 'vt100'} if tty else {})}
        self.exported = set(self.vars) - {'IFS', 'PS1'}
        self.name, self.aliases, self.errors = self.who, {}, Terse(self, 2)
        self.builtins = {**{n: f for n, f in self.builtins.items() if n in INSIDE}, 'help': inside}

    def start_processes(self, above):
        super().start_processes(above or [])
        self.chain[-1].update(cmd=self.who, rss=780, vsz=1560)

    def row(self, pid, cmd):
        return {**super().row(pid, cmd), 'vsz': 1560, 'rss': 780, 'stat': 'R'}

    def wrong(self, e, once=False):
        return reword('sh: %s\n' % e, ASH)


def open_shell(sh):
    new = Ash(sh.world, sh.layer, 'root', sh.event, sh.tty, (sh.visitor, sh.visitor_port), sh.guest, sh.chain)
    new.width, new.height, new.quiet, new.cwd = sh.width, sh.height, True, '/'
    new.vars['PWD'] = '/'
    return new


OWN = {}
IP_USAGE = """ip addr add|del IFADDR dev IFACE | show|flush [dev IFACE] [to PREFIX]
ip route list|flush|add|del|change|append|replace|test ROUTE
ip link set IFACE [up|down] [arp on|off] [multicast on|off]
\t[promisc on|off] [mtu NUM] [name NAME] [qlen NUM] [address MAC]
\t[master IFACE | nomaster]
ip tunnel add|change|del|show [NAME]
\t[mode ipip|gre|sit] [remote ADDR] [local ADDR] [ttl TTL]
ip neigh show|flush [to PREFIX] [dev DEV] [nud STATE]
ip rule [list] | add|del SELECTOR ACTION
"""


def applet(*names):
    def keep(func):
        OWN.update(dict.fromkeys(names, func))
        return func
    return keep


def busybox(sh, args, io):
    """All small programs are this one. It looks at the name it was called with."""
    name, through = args[0].rsplit('/', 1)[-1], False
    if name in ('busybox', 'linuxrc'):
        args, through = args[1:], True
        if not args or args[0] == '--help':
            io.out(Router.busybox + '\nBusyBox is copyrighted by many authors between 1998-2015.\nLicensed under GPLv2. See source distribution for detailed\ncopyright notices.\n\nUsage: busybox [function [arguments]...]\n   or: busybox --list\n'
                   '   or: function [arguments]...\n\n\tBusyBox is a multi-call binary that combines many common Unix\n\tutilities into a single executable.\n\nCurrently defined functions:\n' + wrap(', '.join(HAS)) + '\n')
            return 0
        if args[0] in ('--list', '--list-full'):
            io.out(''.join(n + '\n' for n in HAS))
            return 0
        name = args[0]
    func = OWN.get(name) or (COMMANDS.get(name) or sh.builtins.get(name) if name in HAS else None)
    thin = IO(io.stdin, io.o, Thin(io.e), io.more)
    if func is None:
        io.err('%s: applet not found\n' % name[:80] if name not in HAS else '')
        return 127 if name not in HAS else 1
    if args[1:2] == ['--help']:
        io.err(Router.busybox + '\n\nUsage: %s %s\n' % (name, USAGE.get(name, '[OPTIONS] [ARGS]')))
        return 1
    try:
        return sh.guard(func, [name, *args[1:]], thin) if through else func(sh, [name, *args[1:]], thin)
    except DiskError as e:
        thin.err('%s: %s\n' % (name, e))
        return 1


COMMANDS['on the router'] = busybox      # only a file with this mark leads here, so no server has it
USAGE = {'ls': '[-1AaCxdLHRFplinshrSXvctu] [-w WIDTH] [FILE]...', 'cat': '[-nbvteA] [FILE]...', 'cp': '[-arPLHpfinlsTu] SOURCE DEST', 'rm': '[-irf] FILE...', 'ps': '', 'kill': '[-l] [-SIG] PID...', 'echo': '[-neE] [ARG]...',
         'chmod': '[-Rcvf] MODE[,MODE]... FILE...', 'uname': '[-amnrspvio]', 'mount': '[OPTIONS] [-o OPT] DEVICE NODE', 'dd': '[if=FILE] [of=FILE] [bs=N] [count=N] [skip=N] [seek=N]', 'wget': '[-cqS] [--spider] [-O FILE] [-o LOGFILE] [--header STR] [-P DIR] [-U AGENT] [-T SEC] URL...'}


def wrap(text, width=70):
    out, line = [], '\t'
    for w in text.split(' '):
        if len(line) + len(w) > width:
            out.append(line.rstrip())
            line = '\t'
        line += w + ' '
    return '\n'.join([*out, line.rstrip()]) + '\n'


@applet('ps')
def ps(sh, args, io):
    wide = sh.width if sh.live(io) and sh.width and 'w' not in ''.join(args[1:]) else 0
    io.out('  PID USER       VSZ STAT COMMAND\n')
    for p in sh.everyone().values():
        line = '%5d %-8s%6s %-4s %s' % (p['pid'], p['user'][:8], p['vsz'] if p['vsz'] < 100000 else '%dm' % (p['vsz'] // 1024), p['stat'][:4], p['cmd'])
        io.out((line[:wide] if wide else line) + '\n')


@applet('free')
def free(sh, args, io):
    total = sh.world.mem_kb
    used, cache = int(total * .11), int(total * .06)
    io.out('              total        used        free      shared  buff/cache   available\nMem:   %12d%12d%12d%12d%12d%12d\nSwap:  %12d%12d%12d\n' % (total, used, total - used - cache, 512, cache, total - used - cache // 3, 0, 0, 0))


@applet('uptime')
def uptime(sh, args, io):
    up, (a, b, c) = int(sh.now() - sh.boot()), load(sh.world, sh.now())
    io.out(' %s up %s,  load average: %.2f, %.2f, %.2f\n' % (time.strftime('%H:%M:%S', time.gmtime(sh.now())), ('%d days, ' % (up // DAY) if up >= DAY else '') + '%2d:%02d' % (up % DAY // 3600, up % 3600 // 60), a, b, c))


@applet('ifconfig')
def ifconfig(sh, args, io):
    names = [a for a in args[1:] if a[:1] != '-']
    cards = sh.world.cards()
    if len(names) > 1:
        return 0
    if names and names[0] not in [c[0] for c in cards]:
        io.err('ifconfig: %s: error fetching interface information: Device not found\n' % names[0][:16])
        return 1
    for name, state, mac, ips, mtu in cards:
        if names and name != names[0] or not names and state == 'DOWN' and '-a' not in args:
            continue
        rx, rp, tx, tp = sh.world.flow_of(name, sh.now())
        human = lambda n: '%.1f %s' % ((n / 2 ** 30, 'GiB') if n >= 2 ** 30 else (n / 2 ** 20, 'MiB') if n >= 2 ** 20 else (n / 1024, 'KiB'))
        ip = ips[0].split('/')[0] if ips else ''
        io.out('%-9s Link encap:%s\n' % (name, 'Local Loopback  ' if name == 'lo' else 'Ethernet  HWaddr %s  ' % mac.upper())
               + ('          inet addr:127.0.0.1  Mask:255.0.0.0\n' if name == 'lo' else '          inet addr:%s  Bcast:%s.255  Mask:255.255.255.0\n' % (ip, ip.rpartition('.')[0]) if ip else '')
               + '          UP %s  MTU:%d  Metric:1\n          RX packets:%d errors:0 dropped:0 overruns:0 frame:0\n          TX packets:%d errors:0 dropped:0 overruns:0 carrier:0\n          collisions:0 txqueuelen:1000 \n'
                 '          RX bytes:%d (%s)  TX bytes:%d (%s)\n\n' % ('LOOPBACK RUNNING' if name == 'lo' else 'BROADCAST RUNNING MULTICAST', mtu, rp, tp, rx, human(rx), tx, human(tx)))


@applet('uname')
def uname(sh, args, io):
    if 'a' in ''.join(args[1:]):
        w = sh.world
        io.out('Linux %s %s %s x86_64 GNU/Linux\n' % (w.host, w.system.kernel, w.system.build))
        return 0
    return COMMANDS['uname'](sh, args, io)


@applet('id')
def who_am_i(sh, args, io):
    if args[1:]:
        return COMMANDS['id'](sh, args, io)
    io.out('uid=%d(%s) gid=%d(%s)\n' % (sh.uid, sh.user, sh.uid, sh.user))


@applet('netstat')
def netstat(sh, args, io):
    f, w = ''.join(a.lstrip('-') for a in args[1:]), sh.world
    both, all_ = not {'t', 'u'} & set(f), 'a' in f
    rows = [(kind, a + ':%d' % p, '0.0.0.0:*', 'LISTEN' if kind == 'tcp' else '', '%d/%s' % (pid, prog)) for kind, a, p, prog, pid in w.ports if ('l' in f or all_) and pid in sh.everyone()]
    rows += [('tcp', '%s:23' % w.wan, '%s:%d' % (sh.visitor, sh.visitor_port), 'ESTABLISHED', '717/telnetd')] if 'l' not in f else []
    io.out('Active Internet connections (%s)\nProto Recv-Q Send-Q Local Address           Foreign Address         State       %s\n' % ('servers and established' if all_ else 'only servers' if 'l' in f else 'w/o servers', 'PID/Program name    ' if 'p' in f else ''))
    for kind, here, far, state, prog in rows:
        if both or kind[0] in f:
            io.out('%-3s        0      0 %-23s %-23s %-11s %s\n' % (kind, here, far, state, '%-20s' % prog if 'p' in f else ''))


@applet('ping')
def ping(sh, args, io):
    from .apps import Rest, Stop
    flags, rest = options(args, 'cWwIsitq')
    if not rest:
        io.err(Router.busybox + '\n\nUsage: ping [OPTIONS] HOST\n')
        return 1
    host, w = rest[0][:80], sh.world
    near = host.startswith(('127.', w.net, w.phones, w.cameras)) or host == 'localhost'
    if not near:
        sh.event('outward', tool='ping', target=host)
    if not re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', host) and host != 'localhost':
        sh.delay += 5
        io.err("ping: bad address '%s'\n" % host)
        return 1
    many = min(int(str(flags['c'])[:3]), 200) if str(flags.get('c', '')).isdigit() else 0
    good, base = near or not host.startswith(('10.', '192.168.', '172.16.', '0.')), .4 if near else 11.2 + sum(map(ord, host)) % 60
    line = lambda i: '64 bytes from %s: seq=%d ttl=%d time=%.3f ms\n' % (host, i, 64 if near else 55, base + i * 7 % 5 / 9)
    end = lambda n: '\n--- %s ping statistics ---\n%d packets transmitted, %d packets received, %d%% packet loss\n' % (host, n, n if good else 0, 0 if good else 100) + (
        'round-trip min/avg/max = %.3f/%.3f/%.3f ms\n' % (base, base + .2, base + .444) if good and n else '')

    def live():
        i = 0
        try:
            while not many or i < many:
                yield line(i) if good else ''
                i += 1
                if (yield Rest(1)):
                    yield '^C'
                    break
        except Stop:
            pass
        yield end(i)
    io.out('PING %s (%s): 56 data bytes\n' % (host, '127.0.0.1' if host == 'localhost' else host))
    if sh.live(io):
        sh.app = live()
        return 0
    for i in range(min(many or 4, 5)):
        io.out(line(i) if good else '')
        sh.delay += 1
    io.out(end(min(many or 4, 5)))
    return int(not good)


@applet('telnet', 'nc', 'nslookup', 'traceroute')
def outside(sh, args, io):
    """Everything that wants to go somewhere: it takes long, and then nothing."""
    rest = [a for a in args[1:] if a[:1] != '-']
    if not rest:
        io.err(Router.busybox + '\n\nUsage: %s [OPTIONS] HOST\n' % args[0])
        return 1
    sh.event('outward', tool=args[0], target=' '.join(rest)[:200])
    sh.delay += 6
    host = rest[0][:80]
    if args[0] == 'traceroute':
        io.out('traceroute to %s (%s), 30 hops max, 46 byte packets\n 1  %s (%s)  3.911 ms  3.204 ms  4.118 ms\n' % (host, host, w_gate(sh.world), w_gate(sh.world)) + ''.join(' %d  *  *  *\n' % i for i in range(2, 7)))
        return 0
    io.err(';; connection timed out; no servers could be reached\n\n' if args[0] == 'nslookup' else "%s: can't connect to remote host (%s): Connection timed out\n" % (args[0], host))
    return 1


@applet('route')
def route(sh, args, io):
    w = sh.world
    if args[1:2] and args[1][:1] != '-':
        return 0
    io.out('Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n%-15s %-15s 0.0.0.0         UG    0      0        0 eth0\n' % ('0.0.0.0' if 'n' in ''.join(args[1:]) else 'default', w.wan.rpartition('.')[0] + '.1')
           + ''.join('%-15s *               255.255.255.0   U     0      0        0 %s\n' % (ips[0].rpartition('.')[0] + '.0', name) for name, _, _, ips, _ in w.cards()[1:] if ips))


@applet('ip')
def ip(sh, args, io):
    w, flags, words = sh.world, [a for a in args[1:] if a[:1] == '-'], [a for a in args[1:] if a[:1] != '-']
    what, rest = next((n for n in ('address', 'route', 'link', 'neighbour', 'tunnel', 'rule') if words and n.startswith(words[0])), ''), words[1:]
    if not what:
        io.err('%s multi-call binary.\n\nUsage: ip [OPTIONS] address|route|link|tunnel|neigh|rule [ARGS]\n\nOPTIONS := -f[amily] inet|inet6|link | -o[neline]\n\n' % w.busybox + IP_USAGE)
        return 1
    if rest and rest[0] in ('add', 'del', 'delete', 'set', 'change', 'append', 'replace', 'flush', 'test'):
        return 0
    cards, name = w.cards(), next((n for n in reversed(rest) if n not in ('show', 'list', 'dev', 'to')), None)
    if name and what in ('address', 'link') and name not in [c[0] for c in cards]:
        io.err("ip: can't find device '%s'\n" % name[:16])
        return 1
    if what == 'route':
        io.out('default via %s dev eth0 \n' % w_gate(w) + ''.join('%s.0/24 dev %s scope link  src %s \n' % (ips[0].rpartition('.')[0], n, ips[0].split('/')[0]) for n, _, _, ips, _ in cards[1:] if ips))
    elif what == 'neighbour':
        io.out(''.join('%s dev %s lladdr %s used 0/0/0 probes 1 %s\n' % (a, 'br0.30' if a.startswith(w.cameras) else 'br0.10' if a.startswith(w.phones) else 'br0', mac, 'REACHABLE' if i % 2 else 'STALE') for i, (a, mac) in enumerate(w.neighbours)))
    elif what == 'rule':
        io.out('0:\tfrom all lookup local \n32766:\tfrom all lookup main \n32767:\tfrom all lookup default \n')
    elif what != 'tunnel':
        for i, (n, state, mac, ips, mtu) in enumerate(cards, 1):
            if name not in (None, n):
                continue
            lo, low, slave = n == 'lo', 'UP,LOWER_UP' if state != 'DOWN' else 'UP', ' master br0' if n in ('eth1', 'eth2', 'eth3') else ''
            text = ['%d: %s: <%s,%s> mtu %d qdisc %s%s %sqlen 1000' % (i, n + ('@br0' if '.' in n else ''), 'LOOPBACK' if lo else 'BROADCAST,MULTICAST' if state != 'DOWN' else 'NO-CARRIER,BROADCAST,MULTICAST', low, mtu, 'noqueue' if lo or n[:2] == 'br' else 'fq_codel', slave, '' if lo else 'state %s ' % state),
                    '    link/%s %s brd %s' % ('loopback' if lo else 'ether', mac, '00:00:00:00:00:00' if lo else 'ff:ff:ff:ff:ff:ff')]
            if what == 'address' and ips:
                text += ['    inet %s %sscope %s %s' % (ips[0], '' if lo else 'brd %s.255 ' % ips[0].rpartition('.')[0], 'host' if lo else 'global', n), '       valid_lft forever preferred_lft forever']
            io.out(('\\'.join(text) if any(f.startswith('-o') for f in flags) else '\n'.join(text)) + '\n')


@applet('df')
def df(sh, args, io):
    big = 'h' in ''.join(a for a in args[1:] if a[:1] == '-')
    size = lambda kb: '%.1f%s' % ((kb / 1048576, 'G') if kb >= 1048576 else (kb / 1024, 'M') if kb >= 1024 else (kb, 'K')) if big and kb else str(kb)
    io.out('Filesystem           %s      Used Available Use%% Mounted on\n' % ('     Size' if big else '1K-blocks'))
    for name, kb, used, on in (('/dev/root', 49152, 49152, '/'), ('tmpfs', 999208, 24, '/tmp'), ('tmpfs', 999208, 148, '/var'), ('tmpfs', 512, 0, '/dev'), ('/dev/mtdblock5', 16384, 1812, '/flash')):
        io.out('%-20s %9s %9s %9s %3d%% %s\n' % (name, size(kb), size(used), size(kb - used), used * 100 // kb, on))


@applet('logread')
def logread(sh, args, io):
    io.out(sh.world.log(sh.now()))


@applet('wget')
def wget(sh, args, io):
    return network.busybox_wget(sh, args, io)


@applet('sh', 'ash')
def ash(sh, args, io):
    if args[1:2] == ['--version']:
        io.err('%s: illegal option --\n' % args[0])
        return 2
    return COMMANDS['sh'](sh, ['sh', *args[1:]], io)


@applet('reboot', 'halt', 'poweroff')
def restart(sh, args, io=None):
    sh.event('reboot', how=args[0])
    if sh.layer.ring:
        sh.layer.ring.rebooted(sh.layer)
    sh.layer.boot = sh.now() + 40                            # the small box needs longer than a server
    sh.layer.dead, sh.layer.born, sh.layer.stopped, sh.layer.again = set(), [], set(), {}
    raise HangUp('restarted the machine')


@applet('login')
def login(sh, args, io):
    return 1


@applet('init', 'telnetd', 'syslogd', 'klogd', 'udhcpc', 'httpd', 'crond', 'sync', 'mknod')
def nothing(sh, args, io):
    """Done, and nothing to say."""
    return 0


# --- the command line of the router ------------------------------------------------------
HELP = {
    'user': {'enable': 'Turn on privileged commands', 'exit': 'Exit from the EXEC', 'help': 'Description of the interactive help system', 'logout': 'Exit from the EXEC', 'ping': 'Send echo messages', 'show': 'Show running system information',
             'telnet': 'Open a telnet connection', 'terminal': 'Set terminal line parameters', 'traceroute': 'Trace route to destination'},
    'config': {'access-list': 'Add an access list entry', 'banner': 'Define a login banner', 'crypto': 'Encryption module', 'do': 'To run exec commands in config mode', 'enable': 'Modify enable password parameters', 'end': 'Exit from configure mode',
               'exit': 'Exit from configure mode', 'hostname': "Set system's network name", 'interface': 'Select an interface to configure', 'ip': 'Global IP configuration subcommands', 'line': 'Configure a terminal line', 'logging': 'Modify message logging facilities',
               'no': 'Negate a command or set its defaults', 'ntp': 'Configure NTP', 'router': 'Enable a routing process', 'service': 'Modify use of network based services', 'snmp-server': 'Modify SNMP parameters', 'system': 'System settings',
               'username': 'Establish User Name Authentication', 'vlan': 'Vlan commands'},
    'sub': {'description': 'Interface specific description', 'do': 'To run exec commands in config mode', 'end': 'Exit from configure mode', 'exit': 'Exit from this configuration mode', 'ip': 'Interface Internet Protocol config commands', 'login': 'Enable password checking',
            'mtu': 'Set the interface Maximum Transmission Unit', 'name': 'Name of this entry', 'network': 'Enable routing on an IP network', 'no': 'Negate a command or set its defaults', 'password': 'Set a password', 'shutdown': 'Shutdown the selected interface',
            'speed': 'Configure speed operation', 'switchport': 'Set switching mode characteristics', 'transport': 'Define transport protocols for line'},
}
HELP['admin'] = {**HELP['user'], 'clear': 'Reset functions', 'configure': 'Enter configuration mode', 'copy': 'Copy from one file to another', 'disable': 'Turn off privileged commands', 'erase': 'Erase a filesystem', 'reload': 'Halt and perform a cold restart',
                 'start-shell': 'Open the system shell', 'write': 'Write running configuration to memory'}
SHOW = {'arp': 'ARP table', 'clock': 'Display the system clock', 'history': 'Display the session command history', 'interfaces': 'Interface status and configuration', 'ip': 'IP information', 'logging': 'Show the contents of logging buffers',
        'mac': 'MAC forwarding table', 'privilege': 'Show current privilege level', 'processes': 'Active process statistics', 'running-config': 'Current operating configuration', 'startup-config': 'Contents of startup configuration',
        'users': 'Display information about terminal lines', 'version': 'System hardware and software status', 'vlan': 'VLAN status'}
SHOW_IP = {'arp': 'IP ARP table', 'dhcp': 'Show items in the DHCP database', 'interface': 'IP interface status and configuration', 'nat': 'IP NAT information', 'route': 'IP routing table'}
SECTIONS = {'interface': 'if', 'vlan': 'vlan', 'line': 'line', 'router': 'router', 'crypto': 'crypto', 'system': 'system'}
INJECT = re.compile(r'(ping|traceroute|tracert|nslookup|telnet|tftp)\b([^;|&`$\n]*)(?:;+|\|+|&+|`|\$\()(.*)', re.I)
LINUX = re.compile(r'[;&|>`"\']|\$[({\w]|^\S*busybox\s|^cd\s+/|^/\S')      # no command of a router looks like this
LONGEST = 400                            # lines of a configuration


class Console(Ash):
    """What a visitor sees first: gw>, gw#, gw(config)#."""
    simple, who = True, '/bin/clish'
    mode, section, begun = 'user', '', ''
    below = None                         # the Linux that answers the lines a router does not know

    # --- the lines they type --------------------------------------------------
    @property
    def lines(self):
        """The configuration of this moment, with what this visitor changed."""
        return self.layer.config or self.world.disk.nodes['/flash/startup.conf'].data.splitlines()

    def host(self):
        return next((l.split()[1] for l in self.lines if l.startswith('hostname ') and len(l.split()) > 1), self.world.host)[:60]

    def prompt(self):
        return self.host() + {'user': '>', 'admin': '#', 'config': '(config)#'}.get(self.mode, '(config-%s)#' % SECTIONS.get(self.section.split(' ')[0], 'if'))

    def pieces(self, text, stdin='', keys=False):
        self.begin()
        whole = '\n' in text and self.is_linux(text.strip())          # a loop on several lines
        for line in [text] if whole else text.split('\n')[:200]:
            with self.limit():
                self.status = 0
                self.obey(line.strip()[:4000 if not whole else 65536])
            yield

    def say(self, text):
        self.normal.write(text)

    def words(self, text):
        """What Tab can add, like complete() for the other shells."""
        before, _, last = text.rpartition(' ')
        names = self.after(before.split())
        return len(text) - len(last), sorted(n for n in names if n.startswith(last.lower())) if names else []

    def after(self, words):
        """The words that can follow these ones, with their help."""
        names = self.names()
        for i, w in enumerate(words):
            full = pick(w, names)
            if not isinstance(full, str):
                return {}
            names = SHOW if full == 'show' and not i else SHOW_IP if full == 'ip' and i and words[0][:2] == 'sh' else {'terminal': 'Configure from the terminal'} if full == 'configure' and not i else self.names('admin') if full == 'do' and not i else {}
        return names

    def names(self, mode=None):
        return HELP[(mode or self.mode)]

    def obey(self, line):
        if not line or line[0] in '!#':
            return
        way_out = INJECT.match(line)
        if way_out:                                          # "ping ;sh": many real devices have this hole, and they try it
            return self.slip(way_out)
        words = line.split()
        first = words[0].rsplit('/', 1)[-1].lower()
        if first in SHELLS and (len(words) == 1 or first == 'busybox' and words[1].lower() in SHELLS) and not (first == 'su' and self.mode != 'admin'):
            return self.descend()
        if self.is_linux(line):
            return self.pass_down(line)
        if line[-1] == '?':
            return self.help(line[:-1])
        self.exec(line, words)

    def is_linux(self, text):
        """Some programs forget to ask for "sh". Like a few real routers, this one gives such a line to the Linux below."""
        return bool(LINUX.search(text)) and pick(text.split()[0], self.names()) is None

    def unfinished(self, text):
        return bool(text.strip()) and self.is_linux(text.strip()) and super().unfinished(text)

    def pass_down(self, line):
        self.below = self.below or open_shell(self)
        self.below.steps = 0
        try:
            for _ in self.below.pieces(line, '', self.tty):
                self.below.app = None                        # nothing that wants the keyboard
        except ShellSyntax as e:
            self.below.errors.write(self.wrong(e))
        except (Leave, HangUp, Incomplete):
            pass
        shown, wait = self.below.taken()
        self.shown += [(fd, text) for fd, text, _ in shown]
        self.when += [self.delay + t for _, _, t in shown]
        self.delay += wait
        self.status = self.below.status
        self.next, self.below.next = self.below.next, None   # "cd /tmp; sh"

    def exec(self, line, words):
        names = self.names()
        full = pick(words[0], names)
        if full is None and self.mode == 'sub' and isinstance(pick(words[0], HELP['config']), str):
            self.mode, self.section = 'config', ''           # a command of the level above works too
            return self.exec(line, words)
        if not isinstance(full, str):
            return self.wrong_word(line, 0) if full is None else self.say('%% Ambiguous command:  "%s"\n' % line[:200])
        rest = words[1:]
        if self.mode in ('config', 'sub') and full not in ('do', 'end', 'exit'):
            return self.configure(line, full, rest)
        getattr(self, 'do_' + full.replace('-', '_'))(line, rest)

    def wrong_word(self, line, i):
        """The little mark under the word that is wrong."""
        at = [m.start() for m in re.finditer(r'\S+', line)][i:i + 1]
        self.status = 1
        self.say(' ' * (len(self.prompt()) + (at[0] if at else len(line))) + "^\n% Invalid input detected at '^' marker.\n\n")

    def help(self, line):
        words, part = line.split(), ''
        if words and line[-1:] != ' ':
            part = words.pop().lower()
        names = {k: v for k, v in self.after(words).items() if k.startswith(part)}
        if part:
            return self.say('  '.join(names) + '\n\n' if names else '% Unrecognized command\n')
        self.say(({'user': 'Exec commands:\n', 'admin': 'Exec commands:\n', 'config': 'Configure commands:\n'}.get(self.mode, 'Subcommands:\n') if not words else '') + ''.join('  %-16s %s\n' % x for x in sorted(names.items())) + ('' if words else '\n')
                 if names else '  <cr>\n')

    def descend(self):
        self.next = open_shell(self)
        self.say("\n\nBusyBox %s built-in shell (ash)\nEnter 'help' for a list of built-in commands.\n\n" % ROUTER.busybox)

    def slip(self, m):
        """The command after the ; is for the Linux below."""
        rest = m[3].strip(' `);|&')
        if m[2].split():
            self.reach(m[2].split()[0], 'ping')
        name = rest.split()[0].rsplit('/', 1)[-1] if rest else ''
        if name in ('sh', 'ash', 'bash') and len(rest.split()) == 1:
            return self.descend()
        self.pass_down(rest)

    # --- the commands ----------------------------------------------------------
    def do_enable(self, line, rest):
        self.mode = 'admin'

    def do_disable(self, line, rest):
        self.mode = 'user'

    def do_exit(self, line, rest):
        if self.mode in ('user', 'admin'):
            raise Leave
        self.mode, self.section = ('config', '') if self.mode == 'sub' else ('admin', '')

    def do_logout(self, line, rest):
        raise Leave

    def do_end(self, line, rest):
        self.mode, self.section = 'admin', ''

    def do_help(self, line, rest):
        self.say('Help may be requested at any point in a command by entering\na question mark \'?\'.  If nothing matches, the help list will\nbe empty and you must backup until entering a \'?\' shows the\navailable options.\n\n')

    def do_terminal(self, line, rest):
        pass

    def do_clear(self, line, rest):
        pass

    def do_start_shell(self, line, rest):
        self.descend()

    def do_do(self, line, rest):
        if rest:
            saved, self.mode = self.mode, 'admin'
            try:
                self.exec(line.split(None, 1)[1], rest)
            finally:
                self.mode = saved

    def do_configure(self, line, rest):
        if rest and not 'terminal'.startswith(rest[0].lower()):
            return self.wrong_word(line, 1)
        self.mode = 'config'
        self.say('Enter configuration commands, one per line.  End with CNTL/Z.\n')

    def do_write(self, line, rest):
        if rest and 'terminal'.startswith(rest[0].lower()):
            return self.show_running()
        self.save()

    def save(self):
        self.delay += 1.6
        self.say('Building configuration...\n[OK]\n')

    def do_erase(self, line, rest):
        self.delay += 1
        self.say('[OK]\nErase of nvram: complete\n')

    def do_copy(self, line, rest):
        link = next((w for w in rest if re.match(r'(https?|t?ftp)://\S', w, re.I)), None)
        if link is None:
            return self.save() if len(rest) > 1 else self.say('% Incomplete command.\n\n')
        self.delay += 4
        try:
            network.ask_web(self, link, 'copy')
        except DiskError:
            pass
        self.say('Accessing %s...\n%%Error opening %s (Timed out)\n' % (link[:200], link[:200]))

    def do_reload(self, line, rest):
        def ask():
            from .apps import Ask
            answer = yield Ask('Proceed with reload? [confirm]')
            if answer is not None and answer.strip().lower() in ('', 'y', 'yes'):
                restart(self, ['reload'])
        if self.tty:
            self.app = ask()

    def do_ping(self, line, rest):
        if not rest:
            return self.say('% Incomplete command.\n\n')
        self.reach(rest[0], 'ping')

    def reach(self, host, tool):
        w, host = self.world, host[:80]
        near = host in (w.wan, w.net + '1', w.phones + '1', w.cameras + '1', *(c[1] for c in w.clients))
        if not near:
            self.event('outward', tool=tool, target=host)
        if not re.fullmatch(r'\d{1,3}(\.\d{1,3}){3}', host):
            self.delay += 2
            return self.say('Translating "%s"...domain server (9.9.9.9)\n%% Unrecognized host or address, or protocol not running.\n\n' % host)
        good, ms = near or not host.startswith(('10.', '192.168.', '172.16.', '127.', '0.')), 1 if near else 11 + sum(map(ord, host)) % 60
        self.say('Type escape sequence to abort.\nSending 5, 100-byte ICMP Echos to %s, timeout is 2 seconds:\n' % host)
        for _ in range(5):
            self.delay += ms / 1000 if good else 2
            self.say('!' if good else '.')
        self.say('\nSuccess rate is %s\n' % ('100 percent (5/5), round-trip min/avg/max = %d/%d/%d ms' % (ms, ms, ms + 1 + ms // 9) if good else '0 percent (0/5)'))

    def do_traceroute(self, line, rest):
        if not rest:
            return self.say('% Incomplete command.\n\n')
        self.event('outward', tool='traceroute', target=rest[0][:80])
        self.say('Type escape sequence to abort.\nTracing the route to %s\n' % rest[0][:80])
        self.delay += .2
        self.say('  1 %s.1 4 msec 3 msec 4 msec\n' % self.world.wan.rpartition('.')[0])
        for i in range(2, 5):
            self.delay += 3
            self.say('  %d  *  *  *\n' % i)

    def do_telnet(self, line, rest):
        if not rest:
            return self.say('% Incomplete command.\n\n')
        self.event('outward', tool='telnet', target=' '.join(rest)[:200])
        self.say('Trying %s ...\n' % rest[0][:80])
        self.delay += 6
        self.say('% Connection timed out; remote host not responding\n\n')

    # --- show ----------------------------------------------------------------
    def do_show(self, line, rest, names=SHOW, at=1, tail=''):
        if not rest:
            return self.say('% Incomplete command.\n\n')
        full = pick(rest[0], names)
        if full is None or full is False:
            return self.wrong_word(line, at) if full is None else self.say('%% Ambiguous command:  "%s"\n' % line[:200])
        if full == 'ip' and names is SHOW:
            return self.do_show(line, rest[1:], SHOW_IP, at + 1, 'ip_')
        start = len(self.shown)
        getattr(self, 'show_' + tail + full.split('-')[0])(rest[1:])
        only = re.search(r'\|\s*(i|b|e|s)\w*\s+(.+)', line)
        if only:                                             # show running-config | include password
            text, what = ''.join(t for _, t in self.shown[start:]), only[2].strip().lower()
            lines = text.splitlines(True)
            first = next((i for i, l in enumerate(lines) if what in l.lower()), len(lines))
            del self.shown[start:], self.when[start:]
            if only[1] == 's':
                inside, some = False, []
                for l in lines:
                    inside = what in l.lower() if l[:1] != ' ' else inside
                    some += [l] if inside else []
                return self.say(''.join(some))
            self.say(''.join(lines[first:] if only[1] == 'b' else [l for l in lines if (what in l.lower()) != (only[1] == 'e')]))

    def show_version(self, rest=()):
        w, up = self.world, int(self.now() - self.boot())
        self.say('%s branch gateway, software %s, built %s\nLinux %s, BusyBox %s\n\n%s uptime is %s\nSystem returned to ROM by power-on\nSystem image file is "flash:bg24-%s.bin"\n\n%s, 4 cores\n%dK bytes of memory, 128M bytes of flash\n'
                 '4 Gigabit Ethernet interfaces\nBase ethernet MAC address: %s\nProcessor board ID %s\n\n' % (
                     MODEL, SOFTWARE, time.strftime('%a %d-%b-%y %H:%M', time.gmtime(BUILT)), ROUTER.kernel, ROUTER.busybox.split()[0], self.host(), '%d weeks, %d days, %d hours, %d minutes' % (up // (7 * DAY), up // DAY % 7, up // 3600 % 24, up // 60 % 60),
                     SOFTWARE, w.cpu[0].replace('  ', ' '), w.mem_kb, w.mac, w.serial))

    def show_running(self, rest=()):
        text = '\n'.join(self.lines) + '\n'
        self.delay += .4
        self.shown_config('Building configuration...\n\nCurrent configuration : %d bytes\n' % len(text), text, 'running-config')

    def show_startup(self, rest=()):
        text = self.world.disk.nodes['/flash/startup.conf'].data
        self.shown_config('Using %d out of 262136 bytes\n' % len(text), text, 'startup-config')

    def shown_config(self, head, text, name):
        """Each visitor reads other passwords here. They open nothing, but we know them when they come back."""
        text, names = self.world.co.reveal(text, self.ip)
        self.event('bait', path=name, words=sorted(names))
        self.say(head + text + '\n')

    def down(self, name):
        """Is there a "shutdown" under this interface?"""
        inside = False
        for l in self.lines:
            if l[:1] != ' ':
                inside = l == 'interface ' + name
            elif inside and l == ' shutdown':
                return True
        return False

    def cards(self):
        """[(name, address, how it got it, "up", "down" or "administratively down")]"""
        w = self.world
        rows = [('GigabitEthernet0/%d' % i, w.wan if not i else '', 'DHCP' if not i else 'unset') for i in range(4)] + [('Vlan%d' % n, net + '1', 'manual') for n, net in ((1, w.net), (10, w.phones), (30, w.cameras))]
        return [(n, ip, how, 'administratively down' if self.down(n) else 'up' if n[-1] != '3' else 'down') for n, ip, how in rows]      # nothing is plugged into the last one

    def show_ip_interface(self, rest=()):
        self.say('Interface              IP-Address      OK? Method Status                Protocol\n' + ''.join(
            '%-22s %-15s YES %-6s %-21s %s\n' % (n, ip or 'unassigned', how, up, up if up == 'up' else 'down') for n, ip, how, up in self.cards()) + '\n')

    def show_ip_route(self, rest=()):
        w, up = self.world, w_gate(self.world)
        self.say('Codes: L - local, C - connected, S - static, O - OSPF, B - BGP, * - candidate default\n\nGateway of last resort is %s to network 0.0.0.0\n\nS*    0.0.0.0/0 [254/0] via %s\n' % (up, up)
                 + ''.join('C     %s0/24 is directly connected, %s\nL     %s1/32 is directly connected, %s\n' % (net, n, net, n) for n, net in (('Vlan1', w.net), ('Vlan10', w.phones), ('Vlan30', w.cameras))) + '\n')

    def show_ip_dhcp(self, rest=()):
        self.say('Bindings from all pools:\nIP address       Client-ID/         Lease expiration        Type\n' + ''.join(
            '%-16s %-18s %-23s Automatic\n' % (ip, mac, time.strftime('%b %d %Y %I:%M %p', time.gmtime(self.now() + 3600 * (3 + i * 5 % 19)))) for i, (_, ip, mac, _, net) in enumerate(self.world.clients) if net != 30) + '\n')

    def show_ip_nat(self, rest=()):
        r = random.Random('nat %d' % (self.now() // 60))
        self.say('Pro Inside global         Inside local          Outside local         Outside global\n' + ''.join('tcp %-21s %-21s %-21s %s\n' % (
            '%s:%d' % (self.world.wan, p), '%s:%d' % (self.world.net + r.choice(('41', '42')), p), far, far) for p, far in ((r.randint(20000, 60000), '%s:443' % r.choice(('9.9.9.9', '1.1.1.1'))) for _ in range(6))) + '\n')

    def show_ip_arp(self, rest=()):
        self.show_arp()

    def show_arp(self, rest=()):
        self.say('Protocol  Address          Age (min)  Hardware Addr   Type   Interface\n' + ''.join('Internet  %-16s %8s   %s  ARPA   %s\n' % row for row in [
            (ip, '-', dotted(self.world.mac), n) for n, ip, _, _ in self.cards() if ip] + [(ip, 2 + sum(map(ord, mac)) % 90, dotted(mac), 'Vlan%d' % net) for _, ip, mac, _, net in self.world.clients]) + '\n')

    def show_mac(self, rest=()):
        rows = ['%4d    %-17s DYNAMIC     Gi0/%d\n' % (net, dotted(mac), port) for _, _, mac, port, net in self.world.clients]
        self.say('          Mac Address Table\n-------------------------------------------\n\nVlan    Mac Address       Type        Ports\n----    -----------       --------    -----\n' + ''.join(rows) + 'Total Mac Addresses for this criterion: %d\n\n' % len(rows))

    def show_vlan(self, rest=()):
        names = {'1': 'default', '10': 'phones', '30': 'cameras'}
        for i, l in enumerate(self.lines):
            m = re.fullmatch(r'vlan (\d{1,4})', l)
            if m:
                name = re.match(r' name (\S{1,32})', self.lines[i + 1] if i + 1 < len(self.lines) else '')
                names[m[1]] = name[1] if name else names.get(m[1], 'VLAN%04d' % int(m[1]))
        ports = {'1': 'Gi0/3', '30': 'Gi0/2'}
        self.say('VLAN Name                             Status    Ports\n---- -------------------------------- --------- -------------------------------\n' + ''.join(
            ('%-4s %-32s active    %s' % (n, name, ports.get(n, ''))).rstrip() + '\n' for n, name in sorted(names.items(), key=lambda x: int(x[0]))[:60]) + '\n')

    def show_interfaces(self, rest=()):
        w, now = self.world, self.now()
        want = ''.join(rest).lower().replace('gigabitethernet', 'gi')
        for i, (name, ip, _, up) in enumerate(self.cards()):
            if want and not name.lower().replace('gigabitethernet', 'gi').startswith(want.replace('ge', 'gi') if want[:2] == 'ge' else want):
                continue
            card = 'eth%d' % i if i < 4 else {'Vlan1': 'br0', 'Vlan10': 'br0.10', 'Vlan30': 'br0.30'}[name]
            rx, rp, tx, tp = w.flow_of(card, now)
            mac = next(c[2] for c in w.cards() if c[0] == card)
            self.say('%s is %s, line protocol is %s\n  Hardware is %s, address is %s\n%s  MTU 1500 bytes, BW 1000000 Kbit/sec\n     %d packets input, %d bytes\n     0 input errors, 0 CRC, 0 frame, 0 overrun, 0 ignored\n     %d packets output, %d bytes, 0 underruns\n'
                     % (name, up, up if up == 'up' else 'down', 'Gigabit Ethernet' if i < 4 else 'Ethernet SVI', dotted(mac), '  Internet address is %s/24\n' % ip if ip else '', rp, rx, tp, tx))

    def show_clock(self, rest=()):
        self.say(time.strftime('*%H:%M:%S.000 UTC %a %b %-d %Y\n', time.gmtime(self.now())))

    def show_history(self, rest=()):
        self.say(''.join('  %s\n' % l[:200] for l in self.history[-20:]))

    def show_logging(self, rest=()):
        self.say('Syslog logging: enabled (0 messages dropped)\n\nLog Buffer (65536 bytes):\n\n' + self.world.log(self.now()) + '\n')

    def show_privilege(self, rest=()):
        self.say('Current privilege level is %d\n' % (1 if self.mode == 'user' else 15))

    def show_processes(self, rest=()):
        a, b, c = load(self.world, self.now())
        self.say('CPU utilization for five seconds: %d%%; one minute: %d%%; five minutes: %d%%\n PID  VSZ(KB) Process\n' % (a * 25, b * 25, c * 25) + ''.join('%4d %8d %s\n' % (p['pid'], p['vsz'], p['cmd']) for p in self.everyone().values() if p['vsz']))

    def show_users(self, rest=()):
        self.say('    Line       User       Host(s)              Idle       Location\n   0 con 0                idle                 %s\n*  1 vty 0     %-10s idle                 00:00:00   %s\n' % ('3w2d', self.user, self.visitor)
                 + ''.join('   %d vty %d     %-10s idle                 00:00:%02d   %s\n' % (i + 2, i + 1, user, 4 + i * 11, far) for i, (user, _, far, _) in enumerate(self.others()[:4])) + '\n')

    # --- configure terminal --------------------------------------------------------
    def configure(self, line, full, rest):
        if full == 'no' and not rest or full in ('hostname', 'username', 'description') and not rest:
            return self.say('% Incomplete command.\n\n')
        lines = list(self.lines)
        if full == 'interface':
            name = card_name(''.join(rest))
            if name is None:
                return self.wrong_word(line, 1)
            full, rest = 'interface', [name]
        header = ' '.join([full, *rest])[:200]
        if self.mode == 'config' and (full in SECTIONS and (full != 'vlan' or rest[:1] and rest[0].isdigit())):
            self.mode, self.section = 'sub', header
            if header not in lines and full != 'system' and len(lines) < LONGEST:
                lines[-1:] = [header, '!', 'end']
        elif full == 'no':
            gone = ' '.join(rest).lower()
            a, b = self.place(lines)
            lines = [l for i, l in enumerate(lines) if not (a <= i < b and l.strip().lower().startswith(gone))] if gone != 'hostname' else lines
        elif self.mode == 'sub':
            a, b = self.place(lines)
            if self.section != 'system' and ' ' + header not in lines[a:b] and len(lines) < LONGEST:
                lines.insert(b, ' ' + header)
        elif full == 'hostname':
            if not re.fullmatch(r'[A-Za-z][\w.-]{0,59}', rest[0]):
                return self.say('% Hostname contains one or more illegal characters.\n')
            lines = [header if l.startswith('hostname ') else l for l in lines]
        elif header not in lines and len(lines) < LONGEST:
            lines[-1:] = [header, 'end']
        self.layer.config = lines

    def place(self, lines):
        """(first line, line after the last one) of the section they are in, or of the whole file."""
        if self.mode != 'sub' or self.section not in lines:
            return 0, len(lines)
        a = b = lines.index(self.section) + 1
        while b < len(lines) and lines[b][:1] == ' ':
            b += 1
        return a, b


def pick(word, names):
    """The full word: "sh" can be "show". None when there is no such word, False when there are two."""
    word = word.lower()
    if word in names:
        return word
    found = [n for n in names if n.startswith(word)]
    return found[0] if len(found) == 1 else False if found else None


def card_name(text):
    m = re.fullmatch(r'(g[a-z]*|e[a-z]*|vl[a-z]*)(\d{1,4}(?:/\d{1,2})?)', text.lower())
    if not m or m[1][0] == 'g' and not 'gigabitethernet'.startswith(m[1]) and m[1] != 'ge':
        return None
    if m[1][0] == 'v':
        return 'Vlan' + m[2] if '/' not in m[2] else None
    return 'GigabitEthernet' + m[2] if re.fullmatch(r'0/[0-3]', m[2]) else None


def dotted(mac):
    raw = mac.replace(':', '')
    return '.'.join(raw[i:i + 4] for i in (0, 4, 8))


def w_gate(w):
    return w.wan.rpartition('.')[0] + '.1'


Router.shell, Router.console = Ash, Console
