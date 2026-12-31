"""The parts of a machine that change with time.

A real server is never still: the load moves, counters grow, logs get new
lines. A fake one that gives the same answer twice is easy to recognise.
Everything here is computed from the clock and the seed, so nothing has to
be stored, and two questions in the same second get the same answer.
"""
import functools
import math
import random
import re
import time

from . import procfs
from .node import Node

SLOT = 600                   # logs are made in pieces of ten minutes
HOURS = 26


@functools.lru_cache(8192)
def stamp(t, form='%b %e %H:%M:%S'):
    return time.strftime(form, time.gmtime(t))


def wave(t, *periods):
    """A small movement between -1 and 1."""
    return sum(math.sin(t / p + p) for p in periods) / len(periods)


def load(world, t, dead=False):
    base = world.busy if not dead else world.busy * .04
    out = []
    for i, p in enumerate((60, 300, 900)):
        t2 = t - t % 5
        out.append(max(0.0, base * (1 + (.09 - i * .025) * wave(t2, p / 5, p / 2, p)) + .03 * (1 + wave(t2, p / 7))))
    return out


def meminfo(world, t):
    total = world.mem_kb
    k = 1 + .02 * wave(t - t % 3, 40, 211)
    free, cached, buffers = int(total * .11 * k), int(total * .46), int(total * .02)
    anon, slab, direct = int(total * .3), int(total * .05), (total // 1048576 + 1) * 1048576
    rows = [('MemTotal', total), ('MemFree', free), ('MemAvailable', int(free + cached * .93)), ('Buffers', buffers), ('Cached', cached), ('SwapCached', 0),
            ('Active', int(total * .42 / k)), ('Inactive', int(total * .3)), ('Active(anon)', int(total * .29 / k)), ('Inactive(anon)', 1764), ('Active(file)', int(total * .13 / k)), ('Inactive(file)', int(total * .3) - 1764), ('Unevictable', 18528), ('Mlocked', 18528),
            ('SwapTotal', 4194300), ('SwapFree', 4121852), ('Dirty', 200 + int(150 * k)), ('Writeback', 0), ('AnonPages', anon), ('Mapped', int(total * .04)), ('Shmem', 2104), ('KReclaimable', int(total * .03)),
            ('Slab', slab), ('SReclaimable', int(total * .03)), ('SUnreclaim', slab - int(total * .03)), ('KernelStack', 9120), ('PageTables', 21480), ('NFS_Unstable', 0), ('Bounce', 0), ('WritebackTmp', 0), ('CommitLimit', total // 2 + 4194300), ('Committed_AS', int(total * .5)),
            ('VmallocTotal', 34359738367), ('VmallocUsed', 38204), ('VmallocChunk', 0), ('Percpu', 1280 * world.cores), ('HardwareCorrupted', 0), ('AnonHugePages', 0), ('ShmemHugePages', 0), ('ShmemPmdMapped', 0), ('FileHugePages', 0), ('FilePmdMapped', 0),
            ('HugePages_Total', None), ('HugePages_Free', None), ('HugePages_Rsvd', None), ('HugePages_Surp', None), ('Hugepagesize', 2048), ('Hugetlb', 0), ('DirectMap4k', 208748), ('DirectMap2M', (direct // 2 - 208748) // 2048 * 2048), ('DirectMap1G', direct // 2 // 1048576 * 1048576)]
    return ''.join('%-16s%8d kB\n' % (k_ + ':', v) if v is not None else '%-16s%8d\n' % (k_ + ':', 0) for k_, v in rows)


def traffic(world, t):
    """(received bytes, packets, sent bytes, packets) since the start."""
    s = max(1, t - world.boot)
    rx, tx = int(s * world.flow * (1 + .001 * wave(t, 900))), int(s * world.flow * .4)
    return rx, rx // 655, tx, tx // 543


# --- /proc ------------------------------------------------------------------
def make_proc(w):
    """The files in /proc and /sys that do not belong to one process."""
    def live(path, func, mode=0o444):
        w.file(path, lambda sh=None: func(sh.now() if sh else time.time(), sh), size=0, mode=mode, tag='live', mtime=int(time.time()))

    def fixed(path, text, mode=0o444):
        w.file(path, text, size=0, mode=mode, mtime=int(time.time()))
    s = w.system
    booted = lambda sh: (sh.boot() if sh else w.boot)
    live('/proc/uptime', lambda t, sh: '%.2f %.2f\n' % (t - booted(sh), (t - booted(sh)) * w.cores * (1 - min(.95, w.busy / w.cores))))
    live('/proc/loadavg', lambda t, sh: '%.2f %.2f %.2f %d/%d %d\n' % (*(sh.load() if sh else load(w, t)), 1 + int(t) % 5, 3 * len(w.processes) + 90, sh.pid + 9 if sh else 4242))
    live('/proc/meminfo', lambda t, sh: meminfo(w, t))
    live('/proc/stat', lambda t, sh: stat(w, t, booted(sh)))
    live('/proc/net/dev', lambda t, sh: 'Inter-|   Receive                                                |  Transmit\n face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n'
         '    lo: 88120412  912004    0    0    0     0          0         0 88120412  912004    0    0    0     0       0          0\n'
         '%6s: %d %d    0    0    0     0          0         0 %d %d    0    0    0     0       0          0\n' % (s.iface, *traffic(w, t)))
    name, vendor, family, model, step, mhz, cache = w.cpu
    fixed('/proc/cpuinfo', ''.join(
        f'processor\t: {i}\nvendor_id\t: {vendor}\ncpu family\t: {family}\nmodel\t\t: {model}\nmodel name\t: {name}\n'
        f'stepping\t: {step}\nmicrocode\t: 0x1\ncpu MHz\t\t: {mhz}\ncache size\t: {cache}\nphysical id\t: {i}\nsiblings\t: 1\n'
        f'core id\t\t: 0\ncpu cores\t: 1\napicid\t\t: {i}\ninitial apicid\t: {i}\nfpu\t\t: yes\nfpu_exception\t: yes\ncpuid level\t: 13\nwp\t\t: yes\n'
        f'flags\t\t: {w.flags}\nbugs\t\t: cpu_meltdown spectre_v1 spectre_v2 spec_store_bypass l1tf mds swapgs itlb_multihit\nbogomips\t: {float(mhz) * 2:.2f}\nclflush size\t: 64\n'
        'cache_alignment\t: 64\naddress sizes\t: 46 bits physical, 48 bits virtual\npower management:\n\n' for i in range(w.cores)))
    fixed('/proc/version', f'Linux version {s.kernel} {s.built_by} {s.build}\n')
    fixed('/proc/cmdline', f'BOOT_IMAGE=/boot/vmlinuz-{s.kernel} root=UUID={w.uuid} ro quiet\n')
    fixed('/proc/filesystems', 'nodev\tsysfs\nnodev\ttmpfs\nnodev\tproc\nnodev\tcgroup\nnodev\tcgroup2\nnodev\tdevtmpfs\nnodev\tsecurityfs\nnodev\tsockfs\nnodev\tbpf\nnodev\tpipefs\nnodev\tdevpts\n\text4\nnodev\tmqueue\n' + ('\txfs\n' if s.family == 'redhat' else '\tsquashfs\n'))
    gb = 2097152 // 2
    fixed('/proc/partitions', f'major minor  #blocks  name\n\n 252        0   {80 * gb} vda\n 252        1   {80 * gb - 1024} vda1\n 252       16  {w.disk_gb * gb} vdb\n 252       17  {w.disk_gb * gb - 1024} vdb1\n')
    fixed('/proc/swaps', 'Filename\t\t\t\tType\t\tSize\tUsed\tPriority\n/swap.img                               file\t\t4194300\t72448\t-2\n')
    fixed('/proc/modules', ''.join('%s %d %d - Live 0x0000000000000000\n' % (m, 16384 * (1 + len(m) % 9), len(m) % 3) for m in w.modules))
    fixed('/proc/devices', 'Character devices:\n  1 mem\n  4 tty\n  5 /dev/tty\n136 pts\n\nBlock devices:\n  7 loop\n252 virtblk\n')
    mounts = ''.join('%s %s %s %s 0 0\n' % m for m in w.mounts)
    fixed('/etc/mtab' if w.role == 'box' else '/proc/mounts', mounts)
    w.disk.nodes.pop('/proc/mounts', None) if w.role == 'box' else None
    fixed('/proc/mounts', mounts)
    fixed('/proc/net/tcp', '  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n' + ''.join(
        '%4d: %s:%04X 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 %d 1 0000000000000000 100 0 0 10 0\n'
        % (i, hex_ip(a), p, 20000 + 7 * i) for i, (kind, a, p, _, _) in enumerate(w.ports) if kind == 'tcp'))
    fixed('/proc/net/route', 'Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n%s\t00000000\t%s\t0003\t0\t0\t0\t00000000\t0\t0\t0\n' % (s.iface, hex_ip(w.net + '1')))
    fixed('/proc/net/arp', 'IP address       HW type     Flags       HW address            Mask     Device\n' + ''.join('%-16s 0x1         0x2         %s     *        %s\n' % (ip, mac, s.iface) for ip, mac in w.neighbours))
    kernel = {'osrelease': s.kernel, 'hostname': w.host, 'ostype': 'Linux', 'version': s.build, 'domainname': '(none)', 'pid_max': '4194304', 'threads-max': str(w.mem_kb // 128),
              'randomize_va_space': '2', 'random/entropy_avail': '3741', 'yama/ptrace_scope': '1', 'panic': '0', 'sysrq': '176', 'kptr_restrict': '1', 'dmesg_restrict': '0',
              'core_pattern': '|/usr/share/apport/apport %p %s %c %d %P %E' if s.name == 'Ubuntu' else 'core', 'ngroups_max': '65536', 'tainted': '0', 'nmi_watchdog': '0'}
    r = random.Random('boot:%s:%s' % (w.uuid, w.boot))
    kernel['random/boot_id'] = '%08x-%04x-4%03x-a%03x-%012x' % (r.getrandbits(32), r.getrandbits(16), r.getrandbits(12), r.getrandbits(12), r.getrandbits(48))
    for k, v in kernel.items():
        fixed('/proc/sys/kernel/' + k, v + '\n', 0o644)
    live('/proc/sys/kernel/random/uuid', lambda t, sh: '%08x-%04x-4%03x-b%03x-%012x\n' % tuple(random.getrandbits(n) for n in (32, 16, 12, 12, 48)))
    for k, v in {'fs/file-max': '9223372036854775807', 'fs/inotify/max_user_watches': '65536', 'net/ipv4/ip_forward': '1' if w.role == 'build' else '0', 'net/ipv4/tcp_syncookies': '1',
                 'net/core/somaxconn': '4096', 'vm/swappiness': '60', 'vm/nr_hugepages': '0', 'vm/overcommit_memory': '0', 'vm/drop_caches': '0', 'vm/max_map_count': '65530'}.items():
        fixed('/proc/sys/' + k, v + '\n', 0o644)
    for k, v in {'address': w.mac, 'operstate': 'up', 'mtu': '1500', 'speed': '-1', 'carrier': '1'}.items():
        fixed(f'/sys/class/net/{s.iface}/{k}', v + '\n')
    fixed('/sys/class/net/lo/address', '00:00:00:00:00:00\n')
    for k, v in {'product_name': 'Standard PC (i440FX + PIIX, 1996)', 'sys_vendor': 'QEMU', 'bios_version': '1.13.0-1ubuntu1.1', 'bios_vendor': 'SeaBIOS', 'chassis_vendor': 'QEMU'}.items():
        fixed('/sys/class/dmi/id/' + k, v + '\n')
    fixed('/sys/devices/system/cpu/online', '0-%d\n' % (w.cores - 1))
    fixed('/sys/kernel/mm/transparent_hugepage/enabled', 'always [madvise] never\n', 0o644)
    for i in range(w.cores):
        w.folder('/sys/devices/system/cpu/cpu%d' % i)
    for d in ('/sys/block/vda', '/sys/block/vdb', '/sys/module', '/sys/fs/cgroup', '/sys/bus/pci/devices', '/proc/driver', '/proc/irq', '/proc/tty', '/proc/fs'):
        w.folder(d)
    procfs.fill(w, live, fixed, booted)


def hex_ip(a):
    return ''.join('%02X' % int(x) for x in reversed(a.split('.'))) if a.count('.') == 3 else '00000000'


def stat(w, t, boot):
    s = max(1, t - boot)
    share = min(.95, w.busy / w.cores)
    row = lambda n: '%d %d %d %d %d 0 %d 0 0 0' % (s * 100 * n * share, s * n * .1, s * n * 1.3, s * 100 * n * (1 - share), s * n * .2, s * n * .05)
    return 'cpu  %s\n' % row(w.cores) + ''.join('cpu%d %s\n' % (i, row(1)) for i in range(w.cores)) + \
        'intr %d\nctxt %d\nbtime %d\nprocesses %d\nprocs_running 2\nprocs_blocked 0\n' % (s * 410, s * 702, boot, 20000 + s // 40)


FILES = ('cgroup', 'cmdline', 'comm', 'environ', 'limits', 'maps', 'oom_score', 'stat', 'statm', 'status')      # facts() knows these, procfs.small() the others


def process_names(sh, path):
    if path == '/proc':
        return [str(p) for p in sh.all_pids()] + ['self', 'thread-self']
    m = re.fullmatch(r'/proc/(\d{1,7})(?:/(\w+))?', path)
    if not m or not sh.process(int(m[1])):
        return []
    return ['0', '1', '2', '255'] if m[2] == 'fd' else list(procfs.FOLDERS.get(m[2], ())) if m[2] else list(procfs.IN_A_PROCESS)


def process_file(sh, path):
    if path in ('/proc/self', '/proc/thread-self'):
        return Node('l', str(sh.current), mtime=time.time())
    m = re.fullmatch(r'/proc/(\d{1,7})(?:/([\w/]+))?', path)
    p = sh.process(int(m[1])) if m else None
    if not p:
        return None
    what, cmd, kernel, t = m[2], p['cmd'], p['cmd'][:1] == '[', p.get('t', sh.world.boot)
    owner = sh.users.get(p['user'], (0, '/'))[0]
    if what is None:
        return Node('d', '', 0o555, owner, owner, t, size=0)
    mine = sh.uid in (0, owner)
    first = cmd.split()[0].strip('-:[]') if cmd else ''
    name = cmd.strip('[]') if kernel else 'systemd' if first == '/sbin/init' else first.rsplit('/', 1)[-1]
    node = lambda text, mode=0o444: Node('f', text, mode, owner, owner, t, size=0)
    if what == 'exe':
        real = p.get('exe') or (first if first[:1] == '/' else {'bash': '/usr/bin/bash', 'sshd': '/usr/sbin/sshd', 'nginx': '/usr/sbin/nginx'}.get(name, '/usr/bin/' + name if sh.world.system.family != 'busybox' else '/bin/busybox'))
        real = {'/sbin/init': '/usr/lib/systemd/systemd'}.get(real, real)
        return Node('l', '' if kernel else real, 0o777 if mine else 0, owner, owner, t)
    if what in ('cwd', 'root'):
        return Node('l', works_in(sh, p, cmd) if what == 'cwd' else '/', mtime=t)
    if what == 'fd':
        return Node('d', '', 0o500, owner, owner, t, size=0)
    if what[:3] == 'fd/' and what[3:] in sh.tubes and p.get('own'):      # cat <(ls)
        return Node('f', sh.tubes[what[3:]], 0o500, owner, owner, t)
    if re.fullmatch(r'fd/\d+', what):
        return Node('l', '/dev/pts/0' if sh.tty else '/dev/null', 0o700, owner, owner, t)
    if what == 'mounts':
        return sh.world.disk.nodes['/proc/mounts']
    if what in procfs.FOLDERS or what == 'task':
        return Node('d', '', 0o555, owner, owner, t, size=0)
    if what not in FILES:
        text = procfs.small(what, sh, p, owner, kernel)
        return Node('l', text[1], mtime=t) if isinstance(text, tuple) else None if text is None else node(text, 0o400 if what in ('io', 'mem', 'pagemap', 'stack', 'syscall', 'personality', 'mountstats', 'auxv', 'patch_state') else 0o444)
    return node(lambda: facts(sh, p, name, cmd, kernel, owner)[what](), 0o400 if what == 'environ' else 0o444)      # written when somebody reads it


LIMITS = [('Max cpu time', 'unlimited', 'unlimited', 'seconds'), ('Max file size', 'unlimited', 'unlimited', 'bytes'), ('Max data size', 'unlimited', 'unlimited', 'bytes'), ('Max stack size', 8388608, 'unlimited', 'bytes'), ('Max core file size', 0, 'unlimited', 'bytes'), ('Max resident set', 'unlimited', 'unlimited', 'bytes'),
          ('Max processes', 63432, 63432, 'processes'), ('Max open files', 1024, 1048576, 'files'), ('Max locked memory', 67108864, 67108864, 'bytes'), ('Max address space', 'unlimited', 'unlimited', 'bytes'), ('Max file locks', 'unlimited', 'unlimited', 'locks'), ('Max pending signals', 63432, 63432, 'signals'),
          ('Max msgqueue size', 819200, 819200, 'bytes'), ('Max nice priority', 0, 0, ''), ('Max realtime priority', 0, 0, ''), ('Max realtime timeout', 'unlimited', 'unlimited', 'us')]


def works_in(sh, p, cmd):
    """The folder a program runs in."""
    if p['pid'] in (sh.pid, sh.current):
        return sh.cwd
    place = cmd.split()[0].rsplit('/', 1)[0] if cmd[:1] == '/' else ''
    return place if place.startswith(('/tmp', '/var/tmp', '/dev/shm', '/opt', '/srv', '/home')) else '/'


def facts(sh, p, name, cmd, kernel, owner):
    from .system import used
    rss, own, now = p['rss'], p.get('own', False), sh.now()
    ran, began = used(p, now) * 100 + p['pid'] % 90 * (rss > 0), max(0, int((p.get('t', sh.boot()) - sh.boot()) * 100)) + p['pid'] % 90
    return {
        'comm': lambda: name[:15] + '\n', 'cmdline': lambda: '' if kernel else cmd.replace(' ', '\0') + '\0', 'oom_score': lambda: '0\n',
        'cgroup': lambda: procfs.cgroup(sh, p),
        'environ': lambda: '\0'.join('%s=%s' % (k, sh.vars.get(k, '')) for k in sorted(sh.exported)) + '\0' if p.get('own') else 'LANG=C.UTF-8\0PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin\0',
        'statm': lambda: '%d %d %d 1 0 90 0\n' % (p['vsz'] // 4, rss // 4, rss // 9),
        'stat': lambda: '%d (%s) %s %d %d %d %d %d 4194560 %d 0 0 0 %d %d 0 0 20 %d 1 0 %d %d %d 18446744073709551615 %s 0 0 0 %d 0 0 0 17 %d 0 0 0 0 0 %s 0\n' % (
            p['pid'], name[:15], p['stat'][:1], p.get('ppid', 1), 0 if kernel else p['pid'], 0 if kernel else p['pid'], 34816 if own and sh.tty else 0, p['pid'] if own and sh.tty else -1, rss // 4, ran * 9 // 10, ran - ran * 9 // 10, -20 if '<' in p['stat'] else 0, began, p['vsz'] * 1024, rss // 4,
            '0 0 0 0 0' if kernel else '94210398683136 94210399369865 140725404258864 0 0', 0 if kernel else 65536, p['pid'] % sh.world.cores, '0 0 0 0 0 0 0' if kernel else '94210399615760 94210399663304 94210413846528 140725404261213 140725404261219 140725404261219 140725404262382'),
        'limits': lambda: 'Limit                     Soft Limit           Hard Limit           Units     \n' + ''.join('%-25s %-20s %-20s %-10s\n' % x for x in LIMITS),
        'maps': lambda: '00400000-004e8000 r-xp 00000000 1f:03 212 /bin/busybox\n006e7000-006ea000 rw-p 000e7000 1f:03 212 /bin/busybox\n7f1e5c000000-7f1e5c096000 r-xp 00000000 1f:03 97 /lib/ld-musl-x86_64.so.1\n7ffd0c1f0000-7ffd0c211000 rw-p 00000000 00:00 0 [stack]\n' if sh.world.system.glibc is None else '55d0c4a00000-55d0c4b1d000 r-xp 00000000 fc:01 1835 /usr/bin/%s\n7f1e5c000000-7f1e5c1e5000 r-xp 00000000 fc:01 3712 /usr/lib/x86_64-linux-gnu/libc-%d.%d.so\n7ffd0c1f0000-7ffd0c211000 rw-p 00000000 00:00 0 [stack]\n' % ((name,) + sh.world.system.glibc),
        'status': lambda: 'Name:\t%s\nUmask:\t0022\nState:\t%s\nTgid:\t%d\nNgid:\t0\nPid:\t%d\nPPid:\t%d\nTracerPid:\t0\nUid:\t%d\t%d\t%d\t%d\nGid:\t%d\t%d\t%d\t%d\nFDSize:\t256\nGroups:\t%d \n'
                  'VmPeak:\t%8d kB\nVmSize:\t%8d kB\nVmRSS:\t%8d kB\nThreads:\t1\nSigQ:\t0/63432\nCapInh:\t0000000000000000\nCapPrm:\t%s\nCapEff:\t%s\nCapBnd:\t%s\nNoNewPrivs:\t0\nSeccomp:\t%d\nCpus_allowed_list:\t0-%d\n' % (
                      name[:15], {'R': 'R (running)', 'I': 'I (idle)'}.get(p['stat'][:1], 'S (sleeping)'), p['pid'], p['pid'], p.get('ppid', 1), *[owner] * 9, p['vsz'], p['vsz'], rss,
                      *(['0000003fffffffff' if owner == 0 and sh.world.role != 'box' else '00000000a80425fb' if owner == 0 else '0' * 16] * 2),
                      '0000003fffffffff' if sh.world.role != 'box' else '00000000a80425fb', 2 if sh.world.role == 'box' else 0, sh.world.cores - 1),
    }


# --- logs --------------------------------------------------------------------
def at_work(t):
    g = time.gmtime(t)
    return g.tm_wday < 5 and 7 <= g.tm_hour < 17


def one_slot(w, kind, start):
    """The lines of ten minutes. They never change, so we make them once."""
    if (kind, start) in w.past:
        return w.past[kind, start]
    out, s = [], w.system
    cron = 'CRON' if s.family == 'debian' else 'crond'
    r = random.Random('%s:%s:%s:%d' % (w.co.seed, w.role, kind, start // SLOT))
    pid = 20000 + start // 37 % 30000
    hour = time.gmtime(start)
    if kind == 'auth':
        if w.role == w.co.front:                             # a server with an open port 22 hears this all day
            for i in range(r.randint(2, 9)):
                a, far, who, port = start + r.randint(0, 580), '198.%d.%d.%d' % (r.choice((18, 19)), r.randint(0, 255), r.randint(1, 254)), r.choice(GUESSED), r.randint(30000, 64000)
                known, label = who in w.users, f'sshd[{pid + 11 + 2 * i}]'
                out += ([] if known else [(a, label, f'Invalid user {who} from {far} port {port}')]) + [(a, label, 'pam_unix(sshd:auth): %sauthentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=%s %s' % ('' if known else 'check pass; user unknown; ', far, ' user=' + who if known else '')),
                        (a + 2, label, 'Failed password for %s%s from %s port %d ssh2' % ('' if known else 'invalid user ', who, far, port)), (a + 3, label, 'Connection closed by %s%s %s port %d [preauth]' % ('authenticating user ' if known else 'invalid user ', who, far, port))]
        if 17 * 60 in range(hour.tm_min * 60, hour.tm_min * 60 + SLOT):
            out += [(start + 421, f'{cron}[{pid}]', 'pam_unix(cron:session): session opened for user root by (uid=0)'), (start + 421, f'{cron}[{pid}]', 'pam_unix(cron:session): session closed for user root')]
        if at_work(start) and r.random() < .18:
            who, port, far = r.choice(w.co.people[:3]), r.randint(40000, 60000), w.net + str(r.randint(7, 9))
            a = start + r.randint(0, 200)
            out += [(a, f'sshd[{pid + 3}]', f'Accepted publickey for {who} from {far} port {port} ssh2: ED25519 SHA256:{hash_text(who)}'), (a, f'sshd[{pid + 3}]', f'pam_unix(sshd:session): session opened for user {who} by (uid=0)'),
                    (a + 1, 'systemd-logind[%d]' % w.pid_of('systemd-logind'), f'New session {pid % 9000} of user {who}.')]
            if r.random() < .6:
                out.append((a + 40, 'sudo', f'   {who} : TTY=pts/0 ; PWD=/home/{who} ; USER=root ; COMMAND=/usr/bin/systemctl status {w.main_unit}'))
            out.append((a + r.randint(90, 380), f'sshd[{pid + 3}]', f'pam_unix(sshd:session): session closed for user {who}'))
    elif kind == 'main':
        if 17 * 60 in range(hour.tm_min * 60, hour.tm_min * 60 + SLOT):
            out.append((start + 421, f'{cron}[{pid}]', '(root) CMD (   cd / && run-parts --report /etc/cron.hourly)'))
        for unit, about in r.sample(w.timers, r.choice([0, 1, 1, 2]) if len(w.timers) > 1 else 0):
            a = start + r.randint(0, 500)
            out += [(a, 'systemd[1]', f'Starting {about}...'), (a + 1, 'systemd[1]', f'{unit}: Succeeded.'), (a + 1, 'systemd[1]', f'Finished {about}.' if s.family == 'debian' else f'Started {about}.')]
        for prog, text in r.sample(w.chatter, min(len(w.chatter), r.choice([0, 1, 1, 2]))):
            out.append((start + r.randint(0, 590), '%s[%d]' % (prog, w.pid_of(prog)), text.format(a=r.randint(100, 999), b=r.randint(10, 99), ip=w.net + str(r.randint(7, 60)), who=r.choice(w.co.people))))
    elif kind == 'access' and w.paths:
        for _ in range(r.randint(3, 9) if at_work(start) else r.randint(0, 2)):
            out.append((start + r.randint(0, 599), '', '%s - - [@time] "%s" %d %d "-" "%s"' % (w.net + str(r.randint(7, 60)), *r.choice(w.paths), r.randint(200, 48000), r.choice(BROWSERS))))
    if kind in ('auth', 'main') and w.nightly and hour.tm_hour == w.nightly[0] and hour.tm_min == w.nightly[1] // 10 * 10:
        a = start + w.nightly[1] % 10 * 60 + 1
        out.append((a, f'{cron}[{pid + 9}]', '(root) CMD (%s)' % w.nightly[2]) if kind == 'main' else (a, f'{cron}[{pid + 9}]', 'pam_unix(cron:session): session opened for user root by (uid=0)'))
    if len(w.past) > 4 * HOURS * 3600 // SLOT:
        w.past.clear()
    w.past[kind, start] = out
    return out


def log_lines(w, kind, t, sh=None):
    """[(time, program[pid], text)] for auth, main or access."""
    now = int(t) // SLOT
    out = [x for n in range(now - HOURS * 3600 // SLOT, now + 1) for x in one_slot(w, kind, n * SLOT)]
    if kind == 'auth' and sh:
        people = sh.users
        for a, ip, user, how, ok in sh.layer.logins[-60:]:
            pid = 30000 + int(a) % 30000
            known = user in people
            out.append((int(a), f'sshd[{pid}]', '%s %s for %s%s from %s port %d ssh2' % ('Accepted' if ok else 'Failed', how, '' if known else 'invalid user ', user, ip, 40000 + int(a) % 20000)))
            if ok:
                out.append((int(a), f'sshd[{pid}]', 'pam_unix(sshd:session): session opened for user %s by (uid=0)' % user))
        for a, text in sh.sudo_lines:
            out.append((int(a), 'sudo', text))
    return sorted((x for x in out if x[0] <= t and x[0] >= (sh.boot() if sh else 0)), key=lambda x: x[0])


GUESSED = 'root root root root root root admin admin test ubuntu user oracle postgres git ftpuser hadoop pi guest support deploy mysql nagios www-data dev steam ansible sol validator'.split()
BROWSERS = ['Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36', 'Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:133.0) Gecko/20100101 Firefox/133.0',
            'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15', 'Prometheus/2.45.0']


def hash_text(x):
    r = random.Random('fp:' + x)
    return ''.join(r.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/') for _ in range(43))


def log_text(w, kind):
    def text(sh=None):
        t = sh.now() if sh else time.time()
        if kind == 'access':
            return ''.join(x.replace('@time', time.strftime('%d/%b/%Y:%H:%M:%S +0000', time.gmtime(a)), 1) + '\n' for a, _, x in log_lines(w, kind, t, sh))
        return ''.join('%s %s %s: %s\n' % (stamp(a), w.host, p, x) for a, p, x in log_lines(w, kind, t, sh))
    text.last = lambda: max([a for a, *_ in log_lines(w, kind, time.time())] or [w.boot])      # when the last line came
    return text
