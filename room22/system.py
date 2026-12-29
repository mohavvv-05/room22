"""Commands that describe the machine: who, what, processes, services, logs.

They all read the same facts (world.py, living.py), so "ps", "ss",
"systemctl" and /proc tell the same story.
"""
import posixpath
import calendar
import fnmatch
import re
import time

from .commands import builtin, human, number, options, program, table
from .company import DOMAIN
from .living import load, log_lines, meminfo, stamp, works_in
from .shell import HangUp


def day(t, now):
    """14:02 for today, Nov02 for older."""
    return time.strftime('%H:%M' if time.gmtime(t)[:3] == time.gmtime(now)[:3] else '%b%d', time.gmtime(t))


def used(p, now):
    """Processor seconds a process has used since it started."""
    return max(0, int((now - p['t']) * p['cpu'] / 100 + (now - p['t']) * (sum(map(ord, p['cmd'])) % 17) / 90000 * (p['rss'] > 0 and 'agetty' not in p['cmd'])))


def clock(t):
    """[days-]hours:minutes:seconds, as ps writes it."""
    return ('%d-' % (t // 86400) if t >= 86400 else '') + '%02d:%02d:%02d' % (t % 86400 // 3600, t % 3600 // 60, t % 60)


def clock_top(t, part):
    """top has nine letters for the time: it takes the finest form that fits."""
    return next(x for x in ('%d:%02d.%02d' % (t // 60, t % 60, part), '%d:%02d' % (t // 60, t % 60), '%d,%02d' % (t // 3600, t % 3600 // 60), '%dh' % (t // 3600)) if len(x) <= 9)


def short(cmd):
    if cmd.startswith('/sbin/init'):
        return 'systemd'                         # the first program was started as "init", but this is its name
    return cmd.strip('[]') if cmd[:1] == '[' else posixpath.basename(cmd.split()[0]).strip(':-')[:15] if cmd.split() else ''


# ============================ who and what ================================

@program('whoami')
def whoami(sh, args, io):
    io.out(sh.user + '\n')


@program('id', 'groups')
def ident(sh, args, io):
    flags, rest = options(args)
    user = rest[0] if rest else sh.user
    if user.isdigit():
        user = next((n for n, (i, _) in sh.users.items() if i == int(user[:9])), user)
    if user not in sh.users:
        io.err('id: ‘%s’: no such user\n' % user[:40])
        return 1
    uid = sh.users[user][0]
    if args[0] == 'id':                          # two names, one number: Linux shows the first name
        user = next(n for n, (i, _) in sh.users.items() if i == uid)
    groups = sh.groups[user]
    gid, group = groups[0] if groups else (uid, user)
    if args[0] == 'groups':
        io.out(' '.join(g for _, g in groups) + '\n')
    elif 'G' in flags:
        io.out(' '.join(g if 'n' in flags else str(n) for n, g in groups) + '\n')
    elif 'u' in flags or 'g' in flags:
        io.out(((user if 'n' in flags else str(uid)) if 'u' in flags else group if 'n' in flags else str(gid)) + '\n')
    else:
        io.out('uid=%d(%s) gid=%d(%s) groups=%s%s\n' % (uid, user, gid, group, ','.join('%d(%s)' % g for g in groups),
                                                       ' context=unconfined_u:unconfined_r:unconfined_t:s0-s0:c0.c1023' if sh.world.system.family == 'redhat' and not rest else ''))


@program('uname')
def uname(sh, args, io):
    flags, s = options(args)[0], sh.world.system
    parts = [('s', 'kernel-name', 'Linux'), ('n', 'nodename', sh.world.host), ('r', 'kernel-release', s.kernel), ('v', 'kernel-version', s.build), ('m', 'machine', 'x86_64'),
             ('p', 'processor', 'x86_64'), ('i', 'hardware-platform', 'x86_64'), ('o', 'operating-system', 'GNU/Linux')]
    every = 'a' in flags or 'all' in flags
    if every and s.name.startswith('Debian'):
        parts = [p for p in parts if p[0] not in 'pi']
    io.out(' '.join(v for f, l, v in parts if every or f in flags or l in flags or not flags and f == 's') + '\n')


@program('hostname')
def hostname(sh, args, io):
    flags, rest = options(args)
    if rest:
        return 0
    io.out((sh.world.ip + ' ' + ('172.17.0.1 172.18.0.1 ' if sh.world.boxes else '') if 'I' in flags or 'all-ip-addresses' in flags else sh.world.ip if 'i' in flags else
            DOMAIN if 'd' in flags else sh.world.host + '.' + DOMAIN if 'f' in flags or 'fqdn' in flags else sh.world.host) + '\n')


@program('hostnamectl')
def hostnamectl(sh, args, io):
    w, s = sh.world, sh.world.system
    machine = w.uuid.replace('-', '')
    io.out(f'   Static hostname: {w.host}\n         Icon name: computer-vm\n           Chassis: vm\n        Machine ID: {machine}\n           Boot ID: {w.disk.nodes["/proc/sys/kernel/random/boot_id"].text().strip().replace("-", "")}\n'
           f'    Virtualization: kvm\n  Operating System: {s.pretty}\n' + ('       CPE OS Name: cpe:/o:rocky:rocky:8:GA\n' if s.family == 'redhat' else '') + f'            Kernel: Linux {s.kernel}\n      Architecture: x86-64\n')


@program('lsb_release', on='ubuntu20 ubuntu22 debian11')
def lsb_release(sh, args, io):
    s, flags = sh.world.system, options(args)[0]
    rows = [('i', 'Distributor ID', s.name.split()[0]), ('d', 'Description', s.pretty), ('r', 'Release', s.version), ('c', 'Codename', s.codename)]
    for f, k, v in rows:
        if f in flags or 'a' in flags or not flags:
            io.out(v + '\n' if 's' in flags else '%s:\t%s\n' % (k, v))


@program('timedatectl')
def timedatectl(sh, args, io):
    t = time.gmtime(sh.now())
    io.out('               Local time: %s UTC\n           Universal time: %s UTC\n                 RTC time: %s\n                Time zone: Etc/UTC (UTC, +0000)\nSystem clock synchronized: yes\n              NTP service: active\n          RTC in local TZ: no\n'
           % (time.strftime('%a %F %T', t), time.strftime('%a %F %T', t), time.strftime('%a %F %T', t)))


def up_text(sh):
    from .greet import owner_is_here
    s, n = int(sh.now() - sh.boot()), sh.tty + (owner_is_here(sh) is not None) + len(sh.others())
    days = '%d day%s, ' % (s // 86400, 's' * (s >= 172800)) if s >= 86400 else ''
    clock = '%2d:%02d' % (s % 86400 // 3600, s % 3600 // 60) if s % 86400 >= 3600 else '%d min' % (s % 3600 // 60)
    return ' %s up %s%s,  %s,  load average: %.2f, %.2f, %.2f' % (time.strftime('%H:%M:%S', time.gmtime(sh.now())), days, clock, '%d user%s' % (n, 's' * (n != 1)), *sh.load())


@program('uptime')
def uptime(sh, args, io):
    s = int(sh.now() - sh.boot())
    if '-p' in args:
        bits = [(s // 604800, 'week'), (s % 604800 // 86400, 'day'), (s % 86400 // 3600, 'hour'), (s % 3600 // 60, 'minute')]
        io.out('up ' + ', '.join('%d %s%s' % (n, u, 's' * (n != 1)) for n, u in bits if n) + '\n')
    elif '-s' in args:
        io.out(time.strftime('%F %T\n', time.gmtime(sh.boot())))
    else:
        io.out(up_text(sh) + '\n')


@program('w')
def w(sh, args, io):
    from .greet import owner_is_here
    owner, login = owner_is_here(sh), time.strftime('%H:%M', time.gmtime(sh.chain[0]['t']))
    io.out(up_text(sh) + '\nUSER     TTY      FROM             LOGIN@   IDLE   JCPU   PCPU WHAT\n' + (f'{sh.user:<8} pts/0    {sh.visitor:<16} {login}    0.00s  0.03s  0.00s w\n' if sh.tty else '')
           + (f'{owner[0]:<8} pts/1    {owner[1]:<16} {time.strftime("%H:%M", time.gmtime(owner[2]))}   {min(59, int(sh.now() - owner[2]))}.00s  0.02s  0.02s -bash\n' if owner else '')
           + ''.join(f'{user[:8]:<8} {tty:<8} {far:<16} {time.strftime("%H:%M", time.gmtime(t))}   {int(sh.now()) % 9 + 1}.00s  0.02s  0.01s -bash\n' for user, tty, far, t in sh.others()))


@program('who', 'users')
def who(sh, args, io):
    from .greet import owner_is_here
    owner = owner_is_here(sh)
    here = [(sh.user, 'pts/0', sh.visitor, sh.chain[0]['t'])] * sh.tty + ([(owner[0], 'pts/1', owner[1], owner[2])] if owner else []) + sh.others()      # a single command leaves no line
    if args[0] == 'users':
        io.out(' '.join(sorted(user for user, *_ in here)) + '\n' if here else '')
    else:
        io.out(''.join('%-8s %-12s %s (%s)\n' % (user, tty, time.strftime('%F %H:%M', time.gmtime(t)), far) for user, tty, far, t in here))


@program('last', 'lastb')
def last(sh, args, io):
    w_, now, rows = sh.world, sh.now(), []
    if args[0] == 'lastb':
        from .living import log_lines
        rows = [(t, m[2], m[1], 60) for t, _, text in log_lines(w_, 'auth', now, sh) for m in [re.match(r'Failed password for (?:invalid user )?(\S+) from (\S+)', text)] if m]
    else:
        for i, u in enumerate([w_.people[1], w_.people[2 % len(w_.people)], w_.people[1], w_.system.first_user, w_.people[1]]):
            rows.append((now - (i + .3) * 5.3 * 86400, w_.net + str(7 + i % 3), u, 700 + 611 * i))
        rows += [(t, ip, u, 0 if sh.tty and i == 0 else 60) for i, (t, ip, u, _, ok) in enumerate(reversed(sh.layer.logins)) if ok]
    flags, names = options(args, 'nft')
    most = str(flags.get('n') or next((a[1:] for a in args[1:] if a[:1] == '-' and a[1:].isdigit()), 40 if args[0] == 'last' else 2000))
    full = 'F' in flags or 'fulltimes' in flags
    if names:
        rows = [r for r in rows if r[2] in names]
    for t, ip, u, long in sorted(rows, key=lambda r: -r[0])[:number(most, 40)]:
        end = '  still logged in' if not long else '- %s  (%02d:%02d)' % (stamp(t + long, '%a %b %e %H:%M:%S %Y' if full else '%H:%M'), long // 3600, long % 3600 // 60)
        io.out(f'{u:<8} pts/0        {ip:<16} {stamp(t, "%a %b %e %H:%M:%S %Y" if full else "%a %b %e %H:%M")} {end}\n')
    io.out('\n%s begins %s\n' % ('btmp' if args[0] == 'lastb' else 'wtmp', stamp(now - 27 * 86400, '%a %b %e %H:%M:%S %Y')))


@program('lastlog')
def lastlog(sh, args, io):
    io.out('Username         Port     From             Latest\n')
    seen = {u: (t, ip) for t, ip, u, _, ok in sh.layer.logins if ok}
    for u in sh.users:
        if u in seen or u in sh.world.people[:3]:
            t, ip = seen.get(u, (sh.now() - 5.3 * 86400 * (1 + len(u) % 4), sh.world.net + '7'))
            io.out('%-16s pts/0    %-16s %s\n' % (u, ip, stamp(t, '%a %b %e %H:%M:%S +0000 %Y')))
        else:
            io.out('%-16s                           **Never logged in**\n' % u)


UNIT = {'sec': 1, 'second': 1, 'min': 60, 'minute': 60, 'hour': 3600, 'day': 86400, 'week': 604800, 'fortnight': 1209600}


def moment(text, now):
    """date -d "2 days ago", "2026-01-02 03:04", "@0", "next month"... None when it is no date."""
    text = text.strip().lower().replace('utc', '').replace('gmt', '')[:80]
    m = re.fullmatch(r'@(-?\d{1,11})(?:\.\d+)?', text)
    if m:
        return int(m[1])
    day, clock, rest = None, None, text
    for form in (r'(\d{4})-(\d\d?)-(\d\d?)t?', r'(\d{4})(\d\d)(\d\d)', r'(?P<m>\d\d?)/(?P<d>\d\d?)/(?P<y>\d{4})', r'(?P<d>\d\d?) (?P<n>[a-z]{3})[a-z]* (?P<y>\d{4})', r'(?P<n>[a-z]{3})[a-z]* (?P<d>\d\d?),? (?P<y>\d{4})'):
        m = re.search(r'\b' + form, rest)
        if m:
            g = m.groupdict()
            months = 'jan feb mar apr may jun jul aug sep oct nov dec'.split()
            if g.get('n') and g['n'] not in months:
                continue
            day = (int(g['y']), months.index(g['n']) + 1 if g.get('n') else int(g['m']), int(g['d'])) if g else tuple(map(int, m.groups()))
            rest = rest[:m.start()] + ' ' + rest[m.end():]
            break
    m = re.search(r'\b(\d\d?):(\d\d)(?::(\d\d)(?:\.\d+)?)?\s*([ap]m)?z?', rest)
    if m:
        hour = int(m[1]) % 12 + 12 * (m[4] == 'pm') if m[4] else int(m[1])
        clock = (hour, int(m[2]), int(m[3] or 0))
        rest = rest[:m.start()] + ' ' + rest[m.end():]
    if day and not (1 <= day[1] <= 12 and 1 <= day[2] <= 31) or clock and (clock[0] > 23 or clock[1] > 59):
        return None
    parts = time.gmtime(now)
    year, month, date_, extra = *(day or parts[:3]), 0
    words = re.findall(r'[-+]?\s*\d+|[a-z]+|\S', rest)
    i = 0
    while i < len(words):
        w, n = words[i], 1
        if w in ('now', 'today', 'and', ',', 'z', 'of'):
            i += 1
            continue
        if w in ('tomorrow', 'yesterday', 'midnight', 'noon'):
            extra += 86400 if w == 'tomorrow' else -86400 if w == 'yesterday' else 0
            clock = (0, 0, 0) if w == 'midnight' else (12, 0, 0) if w == 'noon' else clock
            i += 1
            continue
        if w in ('next', 'last', 'this') or re.fullmatch(r'[-+]?\s*\d{1,6}', w):
            n = {'next': 1, 'last': -1, 'this': 0}.get(w) if w[-1:].isalpha() else int(w.replace(' ', ''))
            i += 1
        unit = words[i].rstrip('s') if i < len(words) else ''
        unit = 'sec' if unit == '' and words[i:i + 1] == ['s'] else unit
        days = 'mon tue wed thu fri sat sun'.split()
        i += 1
        if words[i:i + 1] == ['ago']:
            n, i = -n, i + 1
        if unit in UNIT:
            extra += n * UNIT[unit]
        elif unit in ('month', 'year'):
            month += n * (12 if unit == 'year' else 1)
        elif unit[:3] in days:
            step = (days.index(unit[:3]) - parts[6]) % 7
            extra += (step + (7 * (n > 0 and step == 0 and w == 'next')) - (7 if w == 'last' else 0)) * 86400
            clock = clock or (0, 0, 0)
        else:
            return None
    clock = clock or ((0, 0, 0) if day else parts[3:6])
    year, month = year + (month - 1) // 12, (month - 1) % 12 + 1
    if not 1 <= year <= 9999:
        return None
    return calendar.timegm((year, month, 1, *clock)) + (date_ - 1) * 86400 + extra


@program('date')
def date(sh, args, io):
    flags, rest = options(args, 'drsI') if not any(a[:2] == '-I' for a in args[1:]) else ({'I': next(a[2:] for a in args if a[:2] == '-I') or 'date'}, [])
    t = sh.now()
    want = flags.get('d', flags.get('date'))
    if want is not None:
        t = moment(str(want), t)
        if t is None:
            io.err('date: invalid date ‘%s’\n' % str(want)[:80])
            return 1
    elif 'r' in flags:
        node = sh.layer.get(str(flags['r']), sh.cwd)
        if node is None:
            io.err('date: %s: No such file or directory\n' % flags['r'])
            return 1
        t = node.mtime
    elif 's' in flags and sh.uid:
        io.err('date: cannot set date: Operation not permitted\n')
        return 1
    if 'R' in flags:
        rest = ['+%a, %d %b %Y %H:%M:%S +0000']
    elif 'I' in flags or 'iso-8601' in flags:
        kind = str(flags.get('I', flags.get('iso-8601')))
        rest = ['+' + {'seconds': '%Y-%m-%dT%H:%M:%S+00:00', 's': '%Y-%m-%dT%H:%M:%S+00:00', 'minutes': '%Y-%m-%dT%H:%M+00:00', 'hours': '%Y-%m-%dT%H+00:00'}.get(kind, '%Y-%m-%d')]
    default = {'ubuntu20': '%a %d %b %Y %I:%M:%S %p UTC', 'ubuntu22': '%a %b %e %I:%M:%S %p UTC %Y'}.get(sh.world.system.id, '%a %b %e %H:%M:%S UTC %Y')
    form = next((a[1:] for a in rest if a[:1] == '+'), default)
    form = re.sub(r'%(?![aAbBcdDeFgGhHIjklmMnpPrRsStTuUVwWxXyYzZN%])', '%%', form[:200])
    form = form.replace('%s', str(int(t))).replace('%N', '%09d' % int(t % 1 * 1e9)).replace('%P', time.strftime('%p', time.gmtime(t)).lower())
    io.out(time.strftime(form, time.gmtime(t)) + '\n')


@program('nproc')
def nproc(sh, args, io):
    io.out('%d\n' % sh.world.cores)


@program('arch')
def arch(sh, args, io):
    io.out('x86_64\n')


@program('getconf')
def getconf(sh, args, io):
    io.out({'LONG_BIT': '64', 'PAGESIZE': '4096', 'PAGE_SIZE': '4096', '_NPROCESSORS_ONLN': str(sh.world.cores), '_NPROCESSORS_CONF': str(sh.world.cores), 'GNU_LIBC_VERSION': 'glibc %d.%d' % sh.world.system.glibc}.get((args[1:] or [''])[-1], '') + '\n')


@program('lscpu')
def lscpu(sh, args, io):
    name, vendor, family, model, step, mhz, cache = sh.world.cpu
    for k, v in [('Architecture', 'x86_64'), ('CPU op-mode(s)', '32-bit, 64-bit'), ('Byte Order', 'Little Endian'), ('Address sizes', '46 bits physical, 48 bits virtual'), ('CPU(s)', sh.world.cores),
                 ('On-line CPU(s) list', '0-%d' % (sh.world.cores - 1)), ('Thread(s) per core', 1), ('Core(s) per socket', 1), ('Socket(s)', sh.world.cores), ('NUMA node(s)', 1), ('Vendor ID', vendor), ('CPU family', family),
                 ('Model', model), ('Model name', name), ('Stepping', step), ('CPU MHz', mhz), ('BogoMIPS', '%.2f' % (float(mhz) * 2)), ('Hypervisor vendor', 'KVM'), ('Virtualization type', 'full'),
                 ('L1d cache', '%d KiB' % (32 * sh.world.cores)), ('L2 cache', '%d MiB' % sh.world.cores), ('L3 cache', '%d MiB' % (int(cache.split()[0]) // 1024)), ('NUMA node0 CPU(s)', '0-%d' % (sh.world.cores - 1)), ('Flags', sh.world.flags)]:
        io.out('%-33s%s\n' % (k + ':', v))


@program('lspci')
def lspci(sh, args, io):
    io.out('00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)\n00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]\n00:01.1 IDE interface: Intel Corporation 82371SB PIIX3 IDE [Natoma/Triton II]\n'
           '00:01.3 Bridge: Intel Corporation 82371AB/EB/MB PIIX4 ACPI (rev 03)\n00:02.0 VGA compatible controller: Cirrus Logic GD 5446\n00:03.0 Ethernet controller: Red Hat, Inc. Virtio network device\n00:04.0 SCSI storage controller: Red Hat, Inc. Virtio block device\n'
           + ('00:06.0 VGA compatible controller: NVIDIA Corporation %s (rev a1)\n00:06.1 Audio device: NVIDIA Corporation GA102 High Definition Audio Controller (rev a1)\n' % sh.world.gpu['chip'] if sh.world.gpu else ''))


@program('lsusb')
def lsusb(sh, args, io):
    io.out('Bus 001 Device 002: ID 0627:0001 Adomax Technology Co., Ltd QEMU USB Tablet\nBus 001 Device 001: ID 1d6b:0001 Linux Foundation 1.1 root hub\n')


@program('dmidecode', at='/usr/sbin')
def dmidecode(sh, args, io):
    flags = options(args, 'st')[0]
    if 's' in flags:
        io.out({'system-product-name': 'Standard PC (i440FX + PIIX, 1996)', 'system-manufacturer': 'QEMU', 'bios-vendor': 'SeaBIOS', 'system-uuid': sh.world.uuid}.get(str(flags['s']), 'Not Specified') + '\n')
    else:
        io.out('# dmidecode 3.2\nGetting SMBIOS data from sysfs.\nSMBIOS 2.8 present.\n10 structures occupying 511 bytes.\nTable at 0x000F5A80.\n\nHandle 0x0100, DMI type 1, 27 bytes\nSystem Information\n\tManufacturer: QEMU\n'
               '\tProduct Name: Standard PC (i440FX + PIIX, 1996)\n\tVersion: pc-i440fx-4.2\n\tSerial Number: Not Specified\n\tUUID: %s\n\tWake-up Type: Power Switch\n' % sh.world.uuid)


@program('systemd-detect-virt', 'virt-what')
def detect(sh, args, io):
    io.out('docker\n' if sh.world.box else 'kvm\n')


def dmesg_text(w):
    s, gb = w.system, w.mem_kb // 1048576 + 1
    lines = [(0, f'Linux version {s.kernel} {s.built_by} {s.build}'), (0, f'Command line: BOOT_IMAGE=/boot/vmlinuz-{s.kernel} root=UUID={w.uuid} ro quiet'), (0, 'KERNEL supported cpus:'), (0, '  Intel GenuineIntel'), (0, 'BIOS-provided physical RAM map:'),
             (0, 'BIOS-e820: [mem 0x0000000000000000-0x000000000009fbff] usable'), (0, 'BIOS-e820: [mem 0x0000000000100000-0x00000000bffdffff] usable'), (0, 'NX (Execute Disable) protection: active'), (0, 'SMBIOS 2.8 present.'),
             (0, 'DMI: QEMU Standard PC (i440FX + PIIX, 1996), BIOS 1.13.0-1ubuntu1.1 04/01/2014'), (0, 'Hypervisor detected: KVM'), (0, 'kvm-clock: Using msrs 4b564d01 and 4b564d00'), (.000003, 'tsc: Detected %s MHz processor' % w.cpu[5]),
             (.004122, f'Memory: {w.mem_kb - 90112}K/{gb * 1048576 - 524}K available (14339K kernel code, 2400K rwdata, 5008K rodata)'), (.0812, f'smpboot: CPU0: {w.cpu[0]} (family: 0x6, model: {hex(w.cpu[3])}, stepping: {hex(w.cpu[4])})'),
             (.1204, f'smp: Brought up 1 node, {w.cores} CPUs'), (.3411, 'PCI: Using configuration type 1 for base access'), (.7122, 'virtio_blk virtio1: [vda] 167772160 512-byte logical blocks (85.9 GB/80.0 GiB)'),
             (.7201, ' vda: vda1'), (.7312, 'virtio_blk virtio2: [vdb] %d 512-byte logical blocks (%d GB/%d GiB)' % (w.disk_gb * 2097152, w.disk_gb * 1.0737, w.disk_gb)), (.7402, ' vdb: vdb1'),
             (1.204410, 'EXT4-fs (vda1): mounted filesystem with ordered data mode. Opts: (null)' if s.family == 'debian' else 'XFS (vda1): Mounting V5 Filesystem'), (1.8822, f'systemd[1]: systemd {s.systemd} running in system mode.'), (1.8829, 'systemd[1]: Detected virtualization kvm.'),
             (1.8831, 'systemd[1]: Detected architecture x86-64.'), (1.9104, f'systemd[1]: Set hostname to <{w.host}>.'), (3.4411, 'virtio_net virtio0 %s: renamed from eth0' % s.iface if s.iface != 'eth0' else 'virtio_net virtio0: eth0 is up'),
             (4.1201, 'EXT4-fs (vdb1): mounted filesystem with ordered data mode. Opts: (null)' if s.family == 'debian' else 'XFS (vdb1): Ending clean mount'), (6.7713, 'IPv6: ADDRCONF(NETDEV_CHANGE): %s: link becomes ready' % s.iface)]
    return ''.join('[%12.6f] %s\n' % x for x in lines)


@program('dmesg')
def dmesg(sh, args, io):
    text = dmesg_text(sh.world)
    if '-T' in args:
        text = re.sub(r'\[ *([\d.]+)\]', lambda m: '[%s]' % stamp(sh.boot() + float(m[1]), '%a %b %e %H:%M:%S %Y'), text)
    io.out(text)


@program('free')
def free(sh, args, io):
    info = {k: int(v) for k, v in re.findall(r'(\w+):\s+(\d+)', meminfo(sh.world, sh.now()))}
    flags, _ = options(args, 's')
    unit = 1024 if 'm' in flags else 1024 ** 2 if 'g' in flags else 1
    show = (lambda n: human(n * 1024) + 'i' if n else '0B') if 'h' in flags else (lambda n: str(n * 1024 if 'b' in flags else n // unit))
    t, f, a, c = info['MemTotal'], info['MemFree'], info['MemAvailable'], info['Buffers'] + info['Cached']
    st, sf = info['SwapTotal'], info['SwapFree']
    gap = ' ' if sh.world.system.id in ('ubuntu22', 'debian11', 'slim') else ''
    io.out(gap + '              total        used        free      shared  buff/cache   available\n')
    io.out('Mem:    ' + gap + ''.join('%12s' % show(n) for n in (t, t - f - c, f, info['Shmem'], c, a))[1:] + '\n')
    io.out('Swap:   ' + gap + ''.join('%12s' % show(n) for n in (st, st - sf, sf))[1:] + '\n')
    if 't' in flags:
        io.out('Total:  ' + gap + ''.join('%12s' % show(n) for n in (t + st, t - f - c + st - sf, f + sf))[1:] + '\n')


def filesystems(sh):
    """[(device, kind, size, used, folder)] in KB, with what this visitor wrote on top."""
    rows = usual_disks(sh)
    more = {}
    for path, n in list(sh.layer.mine.items()):
        old = sh.layer.disk.nodes.get(path)
        kb = lambda x: -(-x.length(sh) // 4096) * 4 if x is not None and x.kind == 'f' and x.tag != 'live' else 0
        if kb(n) != kb(old):
            i = max(range(len(rows)), key=lambda i: len(rows[i][4]) if path.startswith(rows[i][4].rstrip('/') + '/') else -1)
            more[i] = more.get(i, 0) + kb(n) - kb(old)
    return [r[:3] + (min(r[2], max(0, r[3] + more[i])),) + r[4:] if i in more else r for i, r in enumerate(rows)]


def usual_disks(sh):
    w_, k = sh.world, 1024 * 1024
    if w_.box:
        return [('overlay', 'overlay', w_.disk_gb * k, int(w_.disk_gb * k * .44), '/'), ('tmpfs', 'tmpfs', 65536, 0, '/dev'), ('shm', 'tmpfs', 65536, 0, '/dev/shm'), ('/dev/vdb1', 'ext4', w_.disk_gb * k, int(w_.disk_gb * k * .44), '/etc/hosts')]
    kind, part = 'ext4' if w_.system.family == 'debian' else 'xfs', {'files': .61, 'web': .22, 'db': .47, 'corp': .35, 'build': .44, 'gpu': .71}.get(w_.role, .3)
    first = ('udev' if w_.system.family == 'debian' else 'devtmpfs', 'devtmpfs', w_.mem_kb // 2 - 4096, 0, '/dev')
    rows = [first, ('tmpfs', 'tmpfs', w_.mem_kb // 10, 1688, '/run'), ('/dev/vda1', kind, 80 * k - 1830000, 31 * k, '/'), ('tmpfs', 'tmpfs', w_.mem_kb // 2, 0, '/dev/shm'), ('tmpfs', 'tmpfs', 5120, 0, '/run/lock')]
    rows.append(('/dev/vdb1', kind, int(w_.disk_gb * k * .984), int(w_.disk_gb * k * part), w_.data_folder()))
    if w_.system.name == 'Ubuntu':
        rows += [('/dev/loop0', 'squashfs', 65408, 65408, '/snap/core20/2434'), ('/dev/loop1', 'squashfs', 94080, 94080, '/snap/lxd/24061')]
    if w_.boxes:
        rows += [('overlay', 'overlay', int(w_.disk_gb * k * .984), int(w_.disk_gb * k * part), '/var/lib/docker/overlay2/%s/merged' % b['id'][:64]) for b in w_.boxes]
    return rows + [('tmpfs', 'tmpfs', w_.mem_kb // 10, 0, '/run/user/%d' % sh.uid)]


@program('df')
def df(sh, args, io):
    flags, names = options(args, 'tx')
    rows = filesystems(sh)
    if names:
        path = sh.path(names[0])
        rows = [max((r for r in rows if path == r[4] or path.startswith(r[4].rstrip('/') + '/')), key=lambda r: len(r[4]))]
    big = 'h' in flags or 'H' in flags
    head = ['Filesystem'] + ['Type'] * ('T' in flags) + (['Inodes', 'IUsed', 'IFree', 'IUse%'] if 'i' in flags else ['Size', 'Used', 'Avail', 'Use%'] if big else ['1M-blocks' if 'm' in flags else '1K-blocks', 'Used', 'Available', 'Use%']) + ['Mounted on']
    out = []
    for name, kind, size, use, on in rows:
        left = max(0, int((size - use) * (.95 if name[:5] == '/dev/' and kind == 'ext4' else 1)))
        n = (size // 16, max(1, use // 90), size // 16 - max(1, use // 90)) if 'i' in flags else (size, use, left)
        show = (lambda x: human(x * (1 if 'i' in flags else 1024)) if x else '0') if big else (lambda x: str(x // 1024 if 'm' in flags else x))
        out.append([name] + [kind] * ('T' in flags) + [show(x) for x in n] + ['%d%%' % -(-n[1] * 100 // max(1, n[1] + n[2]))] + [on])
    io.out(table([head] + out, right=set(range(1 + ('T' in flags), len(head) - 1)), least={0: 14, **{i + 1 + ('T' in flags): 5 for i in range(3)}}, gap=1))


@program('mount', 'findmnt')
def mount(sh, args, io):
    if options(args)[1]:
        if sh.uid:
            io.err('mount: only root can do that\n')
            return 1
        io.err('mount: %s: special device %s does not exist.\n' % (args[-1], args[-2] if len(args) > 2 else args[-1]))
        return 32
    for line in sh.world.disk.nodes['/proc/mounts'].text().splitlines():
        d, on, kind, opts = line.split()[:4]
        io.out(f'{d} on {on} type {kind} ({opts})\n')


@program('umount', 'swapoff', 'swapon')
def umount(sh, args, io):
    if args[0] == 'umount' and len(args) > 1 and args[-1] in ('/', '/srv', '/var/lib/mysql', '/var/www', '/var/lib/docker'):
        io.err('umount: %s: target is busy.\n' % args[-1])
        return 32


@program('lsblk', 'blkid', 'fdisk')
def lsblk(sh, args, io):
    w_, kind = sh.world, 'ext4' if sh.world.system.family == 'debian' else 'xfs'
    if args[0] == 'blkid':
        io.out(f'/dev/vda1: UUID="{w_.uuid}" TYPE="{kind}" PARTUUID="{w_.uuid[:8]}-01"\n/dev/vdb1: UUID="{w_.uuid[::-1][:8]}-41d2-4c0f-9a11-{w_.uuid[24:]}" TYPE="{kind}" PARTUUID="{w_.uuid[4:8]}{w_.uuid[:4]}-01"\n')
    elif args[0] == 'fdisk':
        for name, gb in (('vda', 80), ('vdb', w_.disk_gb)):
            io.out(f'Disk /dev/{name}: {gb} GiB, {gb * 1024 ** 3} bytes, {gb * 2097152} sectors\nUnits: sectors of 1 * 512 = 512 bytes\nSector size (logical/physical): 512 bytes / 512 bytes\nDisklabel type: dos\n\n'
                   f'Device     Boot Start       End   Sectors  Size Id Type\n/dev/{name}1  *     2048 {gb * 2097152 - 1:>9} {gb * 2097152 - 2048:>9}  {gb}G 83 Linux\n\n')
    else:
        snaps = 'loop0    7:0    0 63.9M  1 loop /snap/core20/2434\nloop1    7:1    0 91.9M  1 loop /snap/lxd/24061\n' if w_.system.name == 'Ubuntu' else ''
        io.out(f'NAME   MAJ:MIN RM  SIZE RO TYPE MOUNTPOINT\n{snaps}vda    252:0    0   80G  0 disk \n└─vda1 252:1    0   80G  0 part /\nvdb    252:16   0  {w_.disk_gb}G  0 disk \n└─vdb1 252:17   0  {w_.disk_gb}G  0 part {w_.data_folder()}\n')


@program('env', 'printenv')
def env(sh, args, io):
    given, rest, empty = {}, args[1:], False
    while args[0] == 'env' and rest and (rest[0][:1] == '-' or '=' in rest[0]):
        a, rest = rest[0], rest[1:]
        if a in ('-i', '-', '--ignore-environment'):
            empty = True
        elif a == '-u' and rest:
            given[rest.pop(0)] = None
        elif '=' in a and a[0] != '-':
            k, _, given[k] = a.partition('=')
    if args[0] == 'env' and (empty or given) and not rest:
        full = {} if empty else {k: sh.vars[k] for k in USUAL_ORDER if k in sh.exported and k in sh.vars} | {k: sh.vars[k] for k in sorted(sh.exported) if k in sh.vars}
        full.update(given)
        io.out(''.join('%s=%s\n' % x for x in full.items() if x[1] is not None))
        return 0
    if args[0] == 'env' and rest:
        saved = {k: sh.vars.get(k) for k in given}
        out, sh.exported = sh.exported, (sh.exported - ({k for k in sh.exported} if empty else set())) | set(given)
        for k, v in given.items():
            sh.vars.pop(k, None) if v is None else sh.vars.__setitem__(k, v)
        try:
            return sh.call(rest, io)
        finally:
            sh.exported = out
            for k, v in saved.items():
                sh.vars.pop(k, None) if v is None else sh.vars.__setitem__(k, v)
    for k in rest or [k for k in USUAL_ORDER if k in sh.exported] + sorted(k for k in sh.exported if k not in USUAL):
        if k in sh.vars:
            io.out(sh.vars[k] + '\n' if rest else '%s=%s\n' % (k, sh.vars[k]))
        elif rest:
            return 1


USUAL_ORDER = 'SHELL PWD LOGNAME HOME LANG SSH_CONNECTION TERM USER SHLVL SSH_CLIENT PATH SSH_TTY'.split()
USUAL = set(USUAL_ORDER)


@program('locale')
def locale(sh, args, io):
    io.out('LANG=%s\nLANGUAGE=\n' % sh.vars.get('LANG', 'C') + ''.join('LC_%s="%s"\n' % (k, sh.vars.get('LANG', 'C')) for k in ('CTYPE', 'NUMERIC', 'TIME', 'COLLATE', 'MONETARY', 'MESSAGES')) + 'LC_ALL=\n')


@program('getent')
def getent(sh, args, io):
    if len(args) < 2 or args[1] not in ('passwd', 'group', 'shadow', 'hosts', 'services'):
        return 1
    if args[1] == 'hosts' and len(args) > 2:
        role = sh.world.co.role_of(args[2])
        if role:
            io.out('%-15s %s.%s\n' % (sh.world.co.facts[role]['ip'], sh.world.co.facts[role]['host'], DOMAIN))
        return 0 if role else 2
    lines = [l for l in sh.read('/etc/' + args[1]).splitlines(True) if len(args) < 3 or args[2] in l.split(':')[:3:2]]
    io.out(''.join(lines))
    return 0 if lines else 2


# ============================= processes ==================================

FIELDS = {'pid': ('PID', 1), 'ppid': ('PPID', 1), 'user': ('USER', 0), 'uid': ('UID', 1), 'uname': ('USER', 0), 'ruser': ('RUSER', 0), 'cmd': ('CMD', 0), 'args': ('COMMAND', 0), 'command': ('COMMAND', 0), 'comm': ('COMMAND', 0), 'ucmd': ('CMD', 0),
          'pcpu': ('%CPU', 1), '%cpu': ('%CPU', 1), 'c': ('C', 1), 'pmem': ('%MEM', 1), '%mem': ('%MEM', 1), 'rss': ('RSS', 1), 'vsz': ('VSZ', 1), 'stat': ('STAT', 0), 's': ('S', 0), 'state': ('S', 0), 'tty': ('TT', 0), 'tt': ('TT', 0),
          'time': ('TIME', 1), 'etime': ('ELAPSED', 1), 'etimes': ('ELAPSED', 1), 'start': ('STARTED', 1), 'lstart': ('STARTED', 1), 'ni': ('NI', 1), 'pri': ('PRI', 1), 'nlwp': ('NLWP', 1), 'exe': ('EXE', 0)}


def field(sh, p, name, now):
    t = used(p, now)
    e = int(max(0, now - p['t']))
    return {'pid': p['pid'], 'ppid': p['ppid'], 'uid': sh.users.get(p['user'], (0,))[0], 'comm': short(p['cmd']), 'ucmd': short(p['cmd']), 'pcpu': p['cpu'], '%cpu': p['cpu'], 'c': int(min(99, p['cpu'])), 'pmem': p['mem'], '%mem': p['mem'], 'rss': p['rss'], 'vsz': p['vsz'],
            'stat': p['stat'], 's': p['stat'][:1], 'state': p['stat'][:1], 'tty': p['tty'], 'tt': p['tty'], 'time': clock(t), 'etimes': e, 'ni': 0, 'pri': 19, 'nlwp': 1, 'start': day(p['t'], now), 'lstart': stamp(p['t'], '%a %b %e %H:%M:%S %Y'),
            'etime': ('%d-' % (e // 86400) if e >= 86400 else '') + ('%02d:' % (e % 86400 // 3600) if e >= 3600 else '') + '%02d:%02d' % (e % 3600 // 60, e % 60), 'user': p['user'], 'uname': p['user'], 'ruser': p['user'], 'exe': p.get('exe', '-')}.get(name, p['cmd'])


@program('ps')
def ps(sh, args, io):
    words = args[1:]
    long = [a for a in words if a[:2] == '--']
    flags = ''.join(a.lstrip('-') for a in words if a[:2] != '--' and not re.fullmatch(r'[\d,]+', a))
    rows, now = list(sh.everyone().values()), sh.now()
    # Words without "-" (ps aux) are the old way. "-x" too: ps reads the line again in the old way
    old = bool(re.fullmatch(r'[a-zA-Z]+', words[0] if words else '')) or 'x' in ''.join(a for a in words if re.fullmatch(r'-[a-zA-Z]+', a))
    cut_ = (lambda x: x[:sh.width]) if sh.tty and sh.width and io.o is sh.normal and 'w' not in flags else (lambda x: x)
    sort = next((a.split('=', 1)[1] for a in long if a.startswith('--sort=')), '')
    pick = {a: words[i + 1] for i, a in enumerate(words[:-1]) if a in ('-p', 'p', '-C', '-u', '-U', '-o', '-eo', '-axo', 'axo', '-ao', '-Ao', 'o', '--pid', '--ppid', '-efo', '-aeo')}
    if sort:
        key = sort.lstrip('+-')
        rows.sort(key=lambda p: field(sh, p, key if key in FIELDS else 'pid', now), reverse=sort[0] == '-')
    ids = pick.get('-p') or pick.get('p') or pick.get('--pid') or ','.join(a for a in words if re.fullmatch(r'\d+', a))
    if ids:
        rows = [p for p in rows if str(p['pid']) in ids.split(',')]
    if '-C' in pick:
        rows = [p for p in rows if short(p['cmd']) == pick['-C'][:15]]
    if '-u' in pick or '-U' in pick:
        rows = [p for p in rows if p['user'][:8] == (pick.get('-u') or pick.get('-U'))[:8]]
    if old and not ids and not {'-C', '-u', '-U'} & set(pick):
        rows = [p for p in rows if ('a' in flags or p['user'] == sh.user) and ('x' in flags or p['tty'] != '?')]       # a: other people too, x: also without a terminal
    form = next((v for k, v in pick.items() if k.endswith('o')), None) or next((a.split('=', 1)[1] for a in long if a.startswith('--format=')), None)
    if form:
        names = [(n.split('=')[0].split(':')[0].lower(), n.split('=')[1] if '=' in n else None) for n in re.split(r'[, ]+', form) if n][:15]
        head = [(t if t is not None else FIELDS.get(n, (n.upper(), 0))[0]) for n, t in names]
        if not any(k in flags for k in 'eAax') and not ids and '-C' not in pick and '-u' not in pick:
            rows = [p for p in rows if p.get('own') and p['tty'] != '?']
        out = [head] * (any(head) and '--no-headers' not in long) + [[str(field(sh, p, n, now)) for n, _ in names] for p in rows]
        for line in table(out, right={i for i, (n, _) in enumerate(names) if FIELDS.get(n, (0, 0))[1]}, gap=1).splitlines():
            io.out(cut_(line) + '\n')
        return 0
    head = '--no-headers' not in long and 'h' not in flags
    if 'u' in flags and not any(a.startswith('-') and 'e' in a for a in words) and '-u' not in pick:
        io.out('USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n' if head else '')
        for p in rows if old or ids else [p for p in rows if p.get('own') and p['tty'] != '?']:
            t = used(p, now)
            io.out(cut_('%-8s %7d %4s %4s %6d %5d %-8s %-4s %5s %6s %s' % (name8(p['user']), p['pid'], p['cpu'] if p['cpu'] < 100 else int(p['cpu']), p['mem'], p['vsz'], p['rss'], p['tty'], p['stat'], day(p['t'], now), '%d:%02d' % (t // 60, t % 60), tree(sh, p, rows, 'f' in flags) + p['cmd'])) + '\n')
        return 0
    everyone = 'e' in flags or 'A' in flags or old or ids or pick
    rows = rows if everyone else [p for p in rows if p.get('own') and p['tty'] != '?'] if sh.tty else rows[-2:]
    full = 'f' in flags and not old
    io.out(('UID          PID    PPID  C STIME TTY          TIME CMD\n' if full else '    PID TTY      STAT   TIME COMMAND\n' if old else '    PID TTY          TIME CMD\n') if head else '')
    for p in rows:
        t = used(p, now)
        if full:
            io.out(cut_('%-8s %7d %7d %2d %5s %-8s %s %s' % (name8(p['user']), p['pid'], p['ppid'], min(99, p['cpu']), day(p['t'], now), p['tty'], clock(t), p['cmd'])) + '\n')
        elif old:
            io.out(cut_('%7d %-8s %-4s %6s %s' % (p['pid'], p['tty'], p['stat'], '%d:%02d' % (t // 60, t % 60), tree(sh, p, rows, 'f' in flags) + p['cmd'])) + '\n')
        else:
            io.out('%7d %-8s %s %s\n' % (p['pid'], p['tty'], clock(t), short(p['cmd'])))


def name8(user):
    return user if len(user) <= 8 else user[:7] + '+'


def tree(sh, p, rows, wanted):
    if not wanted or p['ppid'] < 2 or p['cmd'][:1] == '[':
        return ''
    deep, everyone = 0, sh.everyone()
    while p and p['ppid'] > 2 and deep < 8:
        p, deep = everyone.get(p['ppid']), deep + 1
    return '    ' * (deep - 1) + ' \\_ ' if deep else ''


@program('pstree')
def pstree(sh, args, io):
    groups = {}
    for p in sh.everyone().values():
        if p['ppid'] == 1 and p['cmd'][:1] != '[':
            groups[short(p['cmd'])] = groups.get(short(p['cmd']), 0) + 1
    names = sorted(groups)
    for i, n in enumerate(names):
        io.out(('systemd─┬─' if i == 0 else '        ├─' if i < len(names) - 1 else '        └─') + ('%d*[%s]' % (groups[n], n) if groups[n] > 1 else n) + '\n')


def top_page(sh, height=40, width=0):
    now, rows = sh.now(), sorted(sh.everyone().values(), key=lambda p: (-p['cpu'], p['pid']))
    info = {k: int(v) / 1024 for k, v in re.findall(r'(\w+):\s+(\d+)', meminfo(sh.world, now))}
    busy = min(99.0, sh.load()[0] / sh.world.cores * 100)
    c, tip = info['Buffers'] + info['Cached'], sum(p['stat'][:1] == 'R' for p in rows)
    lines = ['top -' + up_text(sh), 'Tasks: %3d total, %3d running, %3d sleeping,   0 stopped,   0 zombie' % (len(rows), tip, len(rows) - tip),
             '%%Cpu(s): %4.1f us,  0.4 sy,  0.0 ni, %4.1f id,  0.1 wa,  0.0 hi,  0.0 si,  0.0 st' % (busy, max(0, 99.5 - busy)),
             'MiB Mem : %8.1f total, %8.1f free, %8.1f used, %8.1f buff/cache' % (info['MemTotal'], info['MemFree'], info['MemTotal'] - info['MemFree'] - c, c),
             'MiB Swap: %8.1f total, %8.1f free, %8.1f used. %8.1f avail Mem ' % (info['SwapTotal'], info['SwapFree'], info['SwapTotal'] - info['SwapFree'], info['MemAvailable']), '',
             '    PID USER      PR  NI    VIRT    RES    SHR S  %CPU  %MEM     TIME+ COMMAND']
    size = lambda n: str(n) if n < 10 ** 6 else '%.1fg' % (n / 1048576)
    for p in rows[:max(1, height - 7)]:
        t = used(p, now)
        cpu = round(p['cpu'] * (1 + (hash_(p['pid'], now) - .5) / 30), 1)
        lines.append('%7d %-8s %3s %3s %7s %6s %6s %s %5s %5s %9s %s' % (p['pid'], name8(p['user']), 'rt' if 'migration' in p['cmd'] else 20 if '<' not in p['stat'] else 0, -20 if '<' in p['stat'] else 0, size(p['vsz']), size(p['rss']), size(p['rss'] // 3), p['stat'][:1], cpu if cpu < 1000 else int(cpu), p['mem'], clock_top(t, int(now * 100) % 100), short(p['cmd'])))
    return [l[:width] if width else l for l in lines]


def hash_(a, b):
    return (a * 7919 + int(b) * 104729) % 1000 / 1000


@program('top', 'htop')
def top(sh, args, io):
    if sh.live(io) and '-b' not in args and not any(re.match(r'-\w*b', a) for a in args[1:]):
        from .apps import top as live
        sh.app = live(sh)
        return 0
    flags = options(args, 'nduUpowE')[0]
    if not sh.tty and 'b' not in flags:                  # ssh host top: a real one needs a terminal
        io.err('TERM environment variable not set.\n' if args[0] == 'top' else 'Error opening terminal: unknown.\n')
        return 1
    if args[0] == 'htop' or 'n' not in flags:
        io.out('\n'.join(top_page(sh, 200 if args[0] == 'top' else 30)) + '\n')
        return 0
    if not str(flags['n']).isdigit() or flags['n'] == '0':
        io.err("top: bad iterations argument '%s'\n" % str(flags['n'])[:40])
        return 1
    try:
        wait = min(3600.0, abs(float(flags.get('d', 3))))
    except ValueError:
        io.err("top: bad delay interval '%s'\n" % str(flags['d'])[:40])
        return 1
    for i in range(min(int(flags['n']), 50)):        # the second page comes after the pause, like the real one
        sh.delay += wait if i else .15
        io.out('\n' * bool(i) + '\n'.join(top_page(sh, 200)) + '\n')


@program('vmstat', 'iostat', 'mpstat', 'sar')
def vmstat(sh, args, io):
    info = {k: int(v) for k, v in re.findall(r'(\w+):\s+(\d+)', meminfo(sh.world, sh.now()))}
    busy = int(min(95, sh.world.busy / sh.world.cores * 100))
    io.out('procs -----------memory---------- ---swap-- -----io---- -system-- ------cpu-----\n r  b   swpd   free   buff  cache   si   so    bi    bo   in   cs us sy id wa st\n'
           '%2d  0  %5d %6d %6d %6d    0    0     8    41  410  702 %2d  1 %2d  0  0\n' % (max(1, busy // 20), 72448, info['MemFree'], info['Buffers'], info['Cached'], busy, 99 - busy))


@program('pgrep', 'pidof')
def pgrep(sh, args, io):
    flags, rest = options(args, 'u')
    if not rest:
        return 1
    rows = [p for p in sh.everyone().values() if p['pid'] != sh.current and (rest[-1] in p['cmd'] if 'f' in flags else rest[-1] == short(p['cmd']) if args[0] == 'pidof' or 'x' in flags else rest[-1][:15] in short(p['cmd']))]
    if 'c' in flags:
        io.out('%d\n' % len(rows))
    elif args[0] == 'pidof':
        io.out(' '.join(str(p['pid']) for p in reversed(rows)) + '\n' if rows else '')
    else:
        io.out(''.join('%d%s\n' % (p['pid'], ' ' + (p['cmd'] if 'a' in flags else short(p['cmd'])) if 'a' in flags or 'l' in flags else '') for p in rows))
    return 0 if rows else 1


PWDX = '\nUsage:\n pwdx [options] pid...\n\nOptions:\n -h, --help     display this help and exit\n -V, --version  output version information and exit\n\nFor more details see pwdx(1).\n'


@program('pwdx')
def pwdx(sh, args, io):
    """In which folder does a program run? People ask this about a strange process."""
    if len(args) < 2 or args[1] in ('-h', '--help'):
        (io.out if len(args) > 1 else io.err)(PWDX)
        return int(len(args) < 2)
    if args[1] in ('-V', '--version'):
        io.out('pwdx from procps-ng %s\n' % {'ubuntu20': '3.3.16', 'rocky8': '3.3.15'}.get(sh.world.system.id, '3.3.17'))
        return 0
    bad = 0
    for name in args[1:]:
        m = re.fullmatch(r'(?:/proc/)?(\d{1,9})/?', name)
        if not m:
            io.err('pwdx: invalid process id: %s\n' % name)
            return 1
        p = sh.process(int(m[1]))
        if not p:
            io.err('%s: No such process\n' % name)
        elif sh.uid not in (0, sh.users.get(p['user'], (0, '/'))[0]):
            io.err('%s: Permission denied\n' % name)
        else:
            io.out('%s: %s\n' % (name, works_in(sh, p, p['cmd'])))
            continue
        bad = 1
    return bad


SIGNALS = 'HUP INT QUIT ILL TRAP ABRT BUS FPE KILL USR1 SEGV USR2 PIPE ALRM TERM STKFLT CHLD CONT STOP TSTP TTIN TTOU URG XCPU XFSZ VTALRM PROF WINCH IO PWR SYS'


@builtin('kill')
@program('kill', 'pkill', 'killall', 'skill')
def kill(sh, args, io):
    if args[1:2] == ['-l'] or args[1:2] == ['-L']:
        names = SIGNALS.split()
        known = {str(i): n for i, n in enumerate(names, 1)} | {n: str(i) for i, n in enumerate(names, 1)} | {'SIG' + n: str(i) for i, n in enumerate(names, 1)}
        for a in args[2:20]:
            io.out(known.get(a.upper(), a) + '\n')
        if len(args) > 2:
            return 0
        every = ['%2d) SIG%s' % (i, n) for i, n in enumerate(names, 1)] + ['%2d) SIGRTMIN%s' % (34 + i, '+%d' % i if i else '') for i in range(16)] + ['%2d) SIGRTMAX%s' % (50 + i, '-%d' % (14 - i) if i < 14 else '') for i in range(15)]
        io.out(''.join('\t'.join(every[i:i + 5]) + '\t'[:len(every[i:i + 5]) < 5] + '\n' for i in range(0, len(every), 5)))
        return 0
    if args[1:2] == ['-l']:
        io.out(' 1) SIGHUP\t 2) SIGINT\t 3) SIGQUIT\t 9) SIGKILL\t15) SIGTERM\n')
        return 0
    words, skip, only = [], False, {}
    for i, a in enumerate(args[1:], 2):
        if a in ('-s', '--signal') or a in ('-u', '-U', '-t', '-g', '-P') and args[0] != 'kill':
            skip = True
            if a in ('-u', '-U', '-t'):                      # pkill -u USER, pkill -t pts/1
                only['tty' if a == '-t' else 'user'] = args[i] if i < len(args) else ''
        elif a[0:1] != '-' and not skip:
            words.append(a)
        else:
            skip = False
    full = any(re.fullmatch(r'-\w*f\w*', a) for a in args[1:])
    if only and not words:
        words = ['']
    code = 0 if words else 2
    everyone = sh.everyone()
    for a in words:
        a = str(sh.vars.get('!', '')) if a == '%1' else a
        hits = [p for p in everyone.values() if (str(p['pid']) == a.lstrip('-') if args[0] == 'kill' else a in p['cmd'] if full else a[:15] in ('', short(p['cmd'])) if args[0] == 'killall' else a[:15] in short(p['cmd']))]
        hits = [p for p in hits if (args[0] == 'kill' or not p.get('own')) and all(p.get(k) == v for k, v in only.items())]
        if not hits:
            code = 1
            if args[0] == 'kill':
                io.err('%s: kill: (%s) - No such process\n' % (sh.prefix(), a[:20]))
            elif args[0] == 'killall':
                io.err('%s: no process found\n' % a[:60])
        for p in hits:
            if sh.uid and p['user'] != sh.user:
                io.err('%s: kill: (%d) - Operation not permitted\n' % (sh.prefix(), p['pid']))
                code = 1
                continue
            if p['pid'] == sh.world.rival:
                sh.event('rival', how=' '.join(args)[:120])
            if p['cmd'][:1] == '[' or p['pid'] < 3 or '-0' in args:       # part of the kernel
                continue
            if p in sh.chain:
                if (args[0] == 'kill' or only) and ('-9' in args or '-KILL' in args or 'sshd' in p['cmd']):
                    raise HangUp('closed their own shell')
                continue
            sh.layer.kill(p['pid'])
    return code


# =========================== services and logs ===========================

def unit_of(sh, name):
    name = {'sshd': 'ssh', 'mysql': 'mariadb', 'mysqld': 'mariadb', 'samba': 'smb', 'php-fpm': 'php7.4-fpm', 'redis': 'redis-server'}.get(name, name) if sh.world.system.family == 'debian' else {'ssh': 'sshd'}.get(name, name)
    for tail in ('', '.service'):
        if name + tail in sh.world.services:
            return sh.world.services[name + tail]
    return None


def state(sh, s):
    """(running?, main pid, since when)"""
    pid, at = sh.layer.again.get(s['unit'], (s['pid'], (sh.layer.boot or 0) + s['at'] - sh.world.boot if sh.layer.boot else s['at']))
    return s['unit'] not in sh.layer.stopped and pid not in sh.layer.dead, pid, at


def ago(t, now):
    s = int(now - t)
    if s >= 86400 * 60:
        return '%d months %d days ago' % (s // 2629800, s % 2629800 // 86400)
    if s >= 86400:
        return '%d days ago' % (s // 86400) if s >= 172800 else '1 day %dh ago' % (s % 86400 // 3600)
    return '%dh %dmin ago' % (s // 3600, s % 3600 // 60) if s >= 3600 else '%dmin %ds ago' % (s // 60, s % 60) if s >= 60 else '%ds ago' % s


def journal(sh, unit=None, kernel=False):
    if kernel:
        return [(sh.boot() + float(m[1]), 'kernel', m[2]) for m in re.finditer(r'\[ *([\d.]+)\] (.*)', dmesg_text(sh.world))]
    lines = [x for kind in ('auth', 'main') for x in log_lines(sh.world, kind, sh.now(), sh)]
    for s in sh.world.services.values():
        on, pid, at = state(sh, s)
        lines += [(at, 'systemd[1]', 'Starting %s...' % s['about']), (at + 1, 'systemd[1]', 'Started %s.' % s['about'])]
        if not on:
            lines += [(sh.now() - 1, 'systemd[1]', 'Stopping %s...' % s['about']), (sh.now() - 1, 'systemd[1]', 'Stopped %s.' % s['about'])]
    if unit:
        word = unit['unit'].split('.')[0].split('@')[0]
        base = short(sh.world.by_pid[unit['pid']]['cmd'])
        lines = [x for x in lines if x[1].split('[')[0].split('/')[0] in (word, base, word + 'd') or unit['about'] in x[2] or word == 'cron' and 'CRON' in x[1]]
    return sorted(lines, key=lambda x: x[0])


def journal_text(sh, lines):
    return ''.join('%s %s %s: %s\n' % (stamp(t, '%b %d %H:%M:%S'), sh.world.host, p, x) for t, p, x in lines)


# Services that only work now and then, and the clocks that start them: name -> (seconds between two times, second of the first)
IDLE = {'apt-daily': 'Daily apt download activities', 'apt-daily-upgrade': 'Daily apt upgrade and clean activities', 'e2scrub_all': 'Online ext4 Metadata Check for All Filesystems', 'emergency': 'Emergency Shell', 'fstrim': 'Discard unused blocks on filesystems from /etc/fstab',
        'logrotate': 'Rotate log files', 'man-db': 'Daily man-db regeneration', 'rescue': 'Rescue Shell', 'systemd-tmpfiles-clean': 'Cleanup of Temporary Directories'}
TIMERS = {'apt-daily': (43200, 20520), 'apt-daily-upgrade': (86400, 23460), 'e2scrub_all': (604800, 270600), 'fstrim': (604800, 345600), 'dnf-makecache': (3600, 1260), 'logrotate': (86400, 0), 'man-db': (86400, 1980), 'systemd-tmpfiles-clean': (86400, 50400)}


def idle(sh):
    debian = sh.world.system.family == 'debian'
    return {n: t for n, t in IDLE.items() if debian or n in ('emergency', 'rescue', 'fstrim', 'systemd-tmpfiles-clean')} | ({} if debian else {'dnf-makecache': 'dnf makecache'})


def span(seconds):
    """1h 5min, like systemctl"""
    d, h, m = seconds // 86400, seconds // 3600 % 24, seconds // 60 % 60
    return '%d days' % d if d > 1 else '%d day %dh' % (d, h) if d else '%dh %dmin' % (h, m) if h else '%dmin' % m if m else '%ds' % seconds


@program('systemctl', 'service')
def systemctl(sh, args, io):
    args = re.sub(r'\0--(type|state)\0(?=[a-z])', r'\0--\1=', '\0'.join(args)).split('\0')       # "--type service" is "--type=service"
    flags, words = options(args, 'tn')
    color = sh.tty and io.o is sh.normal
    for quiet in ('no-pager', 'plain', 'full', 'l', 'q', 'quiet', 'no-ask-password', 'system'):       # these change nothing here
        flags.get(quiet)
    if args[0] == 'service':
        if '--status-all' in args:
            io.out(''.join(' [ + ]  %s\n' % u.split('.')[0] for u in sorted(sh.world.services) if '@' not in u))
            return 0
        words = [words[1], words[0]] if len(words) > 1 else words
    verb, names = (words[0], words[1:]) if words else ('list-units', [])
    if verb in ('list-units', 'list-unit-files'):
        rows, whole = [], 'a' in flags or 'all' in flags
        kinds, states = (str(flags.get(x, '')).split(',') for x in ('type', 'state'))
        kinds = [k for k in kinds + str(flags.get('t', '')).split(',') if k]
        for u, s in sorted({**sh.world.services, **({n + '.service': {'about': t, 'idle': True} for n, t in idle(sh).items()} if whole or verb == 'list-unit-files' else {})}.items()):
            on = not s.get('idle') and state(sh, s)[0]
            if kinds and 'service' not in kinds or names and not any(fnmatch.fnmatchcase(u, n if '.' in n else n + '.service') for n in names):
                continue
            if verb == 'list-unit-files':
                rows.append([u, 'static' if s.get('idle') else 'enabled', 'enabled'])
            elif 'failed' not in flags and (on or whole or states != ['']) and (states == [''] or {'active', 'running'} & set(states) and on or {'inactive', 'dead'} & set(states) and not on):
                rows.append([u, 'loaded', 'active' if on else 'inactive', 'running' if on else 'dead', s['about']])
        if 'no-legend' in flags:
            io.out(table([['  ' * (verb == 'list-units') + r[0]] + r[1:] for r in rows], gap=1))
            return 0
        io.out(table([['  UNIT' if verb == 'list-units' else 'UNIT FILE'] + (['LOAD', 'ACTIVE', 'SUB', 'DESCRIPTION'] if verb == 'list-units' else ['STATE', 'VENDOR PRESET'])] + [['  ' * (verb == 'list-units') + r[0]] + r[1:] for r in rows], gap=1))
        io.out('\nLOAD   = Reflects whether the unit definition was properly loaded.\nACTIVE = The high-level unit activation state, i.e. generalization of SUB.\nSUB    = The low-level unit activation state, values depend on unit type.\n\n%d loaded units listed.%s\n' %
               (len(rows), ('' if whole else ' Pass --all to see loaded but inactive units, too.') + '\nTo show all installed unit files use \'systemctl list-unit-files\'.' if rows else '') if verb == 'list-units' else '\n%d unit files listed.\n' % len(rows))
        return 0
    if verb == 'list-timers':
        now, rows = int(sh.now()), []
        for name, (every, at) in ((n, t) for n, t in TIMERS.items() if n in idle(sh)):
            last = (now - at) // every * every + at
            left, ago_ = last + every - now, now - last
            rows.append([last + every, stamp(last + every, '%a %F %T UTC'), span(left) + ' left', stamp(last, '%a %F %T UTC'), span(ago_) + ' ago', name + '.timer', name + '.service'])
        io.out(table([['NEXT', 'LEFT', 'LAST', 'PASSED', 'UNIT', 'ACTIVATES']] + [r[1:] for r in sorted(rows)], gap=1) + '\n%d timers listed.\n%s' % (len(rows), '' if 'a' in flags or 'all' in flags else 'Pass --all to see loaded but inactive timers, too.\n'))
        return 0
    if verb in ('daemon-reload', 'daemon-reexec', 'reset-failed'):
        return 0
    if verb in ('reboot', 'poweroff', 'halt'):
        return reboot(sh, [verb], io)
    if verb == 'status' and not names:
        io.out('● %s\n    State: running\n     Jobs: 0 queued\n   Failed: 0 units\n    Since: %s; %s\n' % (sh.world.host, stamp(sh.boot(), '%a %F %T UTC'), ago(sh.boot(), sh.now())))
        return 0
    code = 0
    for name in names:
        s = unit_of(sh, name)
        full = name if '.' in name else name + '.service'
        if s is None:
            text = {'is-active': 'inactive\n', 'is-enabled': 'Failed to get unit file state for %s: No such file or directory\n' % full, 'status': 'Unit %s could not be found.\n' % full,
                    'enable': 'Failed to enable unit: Unit file %s does not exist.\n' % full, 'disable': 'Failed to disable unit: Unit file %s does not exist.\n' % full}.get(verb, 'Failed to %s %s: Unit %s not %s.\n' % (verb, full, full, 'loaded' if verb in ('stop', 'reload') else 'found'))
            mine = sh.layer.raw('/etc/systemd/system/' + full)
            if mine is not None and verb != 'status':          # a service they wrote themselves: it "works"
                m = re.search(r'ExecStart=(\S+)(.*)', mine.text(sh))
                if m and verb in ('start', 'restart') or m and 'now' in flags:
                    sh.give_birth(m[1], [m[1]] + m[2].split())
                io.err('Created symlink /etc/systemd/system/multi-user.target.wants/%s → /etc/systemd/system/%s.\n' % (full, full) if verb == 'enable' else '')
                io.out({'is-active': 'active\n', 'is-enabled': 'enabled\n'}.get(verb, ''))
                continue
            (io.out if verb == 'is-active' else io.err)(text)
            code = {'status': 4, 'is-active': 3, 'is-enabled': 1}.get(verb, 5)
            continue
        on, pid, at = state(sh, s)
        if verb == 'is-active':
            io.out('active\n' if on else 'inactive\n')
            code = 0 if on else 3
        elif verb == 'is-enabled':
            io.out('enabled\n')
        elif verb in ('stop', 'start', 'restart', 'reload', 'disable', 'enable', 'mask', 'try-restart'):
            if sh.uid:
                io.err('Failed to %s %s: Interactive authentication required.\nSee system logs and \'systemctl status %s\' for details.\n' % (verb, s['unit'], s['unit']))
                return 1
            sh.event('service', name=s['unit'], how=verb)
            sh.delay += .4
            if verb == 'stop' or verb in ('disable', 'mask') and 'now' in flags:
                sh.layer.stopped.add(s['unit'])
            elif verb in ('start', 'restart', 'try-restart') and not (verb == 'start' and on):
                sh.layer.stopped.discard(s['unit'])
                sh.layer.again[s['unit']] = (sh.tick(), sh.now())
            if verb in ('disable', 'mask'):
                io.err('Removed /etc/systemd/system/multi-user.target.wants/%s.\n' % s['unit'])
        elif verb in ('cat', 'show'):
            io.out('# /lib/systemd/system/%s\n[Unit]\nDescription=%s\nAfter=network.target\n\n[Service]\nExecStart=%s\nRestart=on-failure\n\n[Install]\nWantedBy=multi-user.target\n' % (s['unit'], s['about'], sh.world.by_pid[s['pid']]['cmd']))
        elif verb == 'status':
            lib = '/lib/systemd/system/' if sh.world.system.family == 'debian' else '/usr/lib/systemd/system/'
            dot = ('\x1b[0;1;32m●\x1b[0m' if on else '●') if color else '●'
            word = ('\x1b[0;1;32mactive (running)\x1b[0m' if color else 'active (running)') if on else 'inactive (dead)'
            io.out(f'{dot} {s["unit"]} - {s["about"]}\n     Loaded: loaded ({lib}{s["unit"]}; enabled; vendor preset: enabled)\n     Active: {word} since {stamp(at if on else sh.now() - 20, "%a %F %T UTC")}; {ago(at if on else sh.now() - 20, sh.now())}\n')
            if on:
                rows = [p for p in sh.everyone().values() if p.get('unit') == s['unit'] and not p.get('own') and p not in sh.layer.born]
                io.out(f'   Main PID: {pid} ({short(rows[0]["cmd"]) if rows else "?"})\n      Tasks: {s["tasks"] * 2 + 1} (limit: {sh.world.mem_kb // 850})\n     Memory: {s["rss"] / 1024 * .4:.1f}M\n     CGroup: /system.slice/{s["unit"]}\n')
                for i, p in enumerate(rows):
                    io.out('             %s%d %s\n' % ('└─' if i == len(rows) - 1 else '├─', p['pid'], p['cmd']))
            tail_ = journal(sh, s)[-8:]
            io.out('\n' + journal_text(sh, tail_) if tail_ else '')
            code = 0 if on else 3
    return code


@program('journalctl')
def journalctl(sh, args, io):
    flags, rest = options(args, 'unpSU')
    unit = unit_of(sh, str(flags.get('u', '')) or str(flags.get('unit', ''))) if 'u' in flags or 'unit' in flags else None
    if ('u' in flags or 'unit' in flags) and unit is None:
        io.out('-- No entries --\n')
        return 0
    lines = journal(sh, unit, 'k' in flags)
    if flags.get('since') in ('today', 'yesterday'):
        lines = [x for x in lines if x[0] > sh.now() // 86400 * 86400 - 86400 * (flags['since'] == 'yesterday')]
    if 'n' in flags or 'e' in flags or 'f' in flags:
        lines = lines[-number(flags.get('n', 10 if 'f' in flags else 1000), 10):]
    if 'r' in flags:
        lines.reverse()
    head = '-- Logs begin at %s UTC, end at %s UTC. --\n' % (stamp(sh.boot(), '%a %F %T'), stamp(sh.now(), '%a %F %T')) if sh.world.system.id != 'ubuntu22' else ''
    text = head + journal_text(sh, lines)
    if sh.live(io) and 'no-pager' not in flags:
        from .apps import follow, pager
        if 'f' in flags:
            sh.app = follow(sh, text, lambda: journal_text(sh, journal(sh, unit)[-300:]))
        else:
            sh.app = pager(sh, text, end='e' in flags)
        return 0
    io.out(text)


@program('reboot', 'shutdown', 'poweroff', 'halt', 'init', 'telinit', at='/usr/sbin')
def reboot(sh, args, io):
    if sh.uid:
        io.err('Failed to set wall message, ignoring: Interactive authentication required.\nFailed to reboot system via logind: Interactive authentication required.\n')
        return 1
    if args[0] == 'shutdown' and '-c' in args or args[0] in ('init', 'telinit') and args[1:] not in (['6'], ['0']):
        return 0
    sh.event('reboot', how=' '.join(args)[:80])
    if sh.layer.ring:
        sh.layer.ring.rebooted(sh.layer)
    sh.layer.boot = sh.now() + 21
    sh.layer.dead, sh.layer.born, sh.layer.stopped, sh.layer.again = {sh.world.rival} - {None}, [], set(), {}
    raise HangUp('restarted the machine')


@program('lsmod')
def lsmod(sh, args, io):
    io.out('Module                  Size  Used by\n' + ''.join('%-19s %8d  %d\n' % (m, 16384 * (1 + len(m) % 9), len(m) % 3) for m in sh.world.modules))


@program('modinfo', 'insmod', 'rmmod', 'modprobe', at='/usr/sbin')
def modprobe(sh, args, io):
    rest = options(args)[1]
    if args[0] == 'insmod' and rest:
        sh.event('rootkit', what=rest[0][:200])
        io.err("insmod: ERROR: could not insert module %s: Key was rejected by service\n" % rest[0])
        return 1
    if rest and rest[0] not in sh.world.modules and args[0] == 'modprobe' and rest[0] not in ('msr', 'ip_tables', 'overlay', 'br_netfilter'):
        io.err('modprobe: FATAL: Module %s not found in directory /lib/modules/%s\n' % (rest[0][:60], sh.world.system.kernel))
        return 1


@program('sysctl', at='/usr/sbin')
def sysctl(sh, args, io):
    flags, rest = options(args, 'r')
    quiet, skip = 'q' in flags or 'quiet' in flags, 'e' in flags or 'ignore' in flags
    only, code = 'n' in flags or 'values' in flags, 0
    if 'p' in flags or 'load' in flags or 'system' in flags:              # the settings from a file
        files = rest or [flags['load']] if isinstance(flags.get('load'), str) or rest else ['/etc/sysctl.conf']
        if 'system' in flags:
            files = ['/etc/sysctl.d/' + n for n in sorted(sh.layer.list('/etc/sysctl.d')) if n.endswith('.conf')] + ['/etc/sysctl.conf']
        rest = []
        for name in files:
            node = sh.layer.raw(sh.path(name))
            if 'system' in flags:
                io.out('* Applying %s ...\n' % name)
            if node is None:
                io.err('sysctl: cannot open "%s": No such file or directory\n' % name)
                return 255
            rest += [re.sub(r'\s*=\s*', '=', x.strip(), count=1) for x in node.text(sh).split('\n') if '=' in x and x.strip()[0] not in '#;'][:200]
    elif 'a' in flags or 'A' in flags or 'all' in flags:
        rest = [f[10:].replace('/', '.') for f in sh.world.disk.nodes if f.startswith('/proc/sys/') and sh.world.disk.nodes[f].kind == 'f']
    elif not rest:
        io.err('sysctl: no variables specified\nTry `sysctl --help\' for more information.\n' if 'w' in flags or 'write' in flags else '\nUsage:\n sysctl [options] [variable[=value] ...]\n\nFor more details see sysctl(8).\n')
        return 1
    for name in rest:
        k, eq, v = name.partition('=')
        path = '/proc/sys/' + k.strip().replace('.', '/')
        node = sh.layer.raw(path)
        if ('w' in flags or 'write' in flags) and not eq:
            io.err('sysctl: "%s" must be of the form name=value\n' % k)
            code = 1
        elif node is None:
            if not skip:
                io.err('sysctl: cannot stat %s: No such file or directory\n' % path)
                code = 255
        elif eq and sh.uid:
            io.err('sysctl: permission denied on key "%s"%s\n' % (k.strip(), ', ignoring' if skip else ''))
            code = code if skip else 255
        else:
            if eq:
                sh.layer.change(path, data=v.strip() + '\n')
            value = v.strip() if eq else node.text(sh).strip()
            if 'N' in flags or 'names' in flags:
                io.out(k.strip() + '\n')
            elif not (eq and quiet):
                io.out(value + '\n' if only else '%s = %s\n' % (k.strip(), value))
    return code


@program('wrmsr', 'rdmsr', at='/usr/sbin', on='gpu')
def msr(sh, args, io):
    """Miners change a setting of the processor to go faster. A virtual machine says no, and that is what this one is."""
    flags, rest = options(args, 'pf')
    write = args[0] == 'wrmsr'
    if len(rest) < 1 + write:
        io.err('Usage: wrmsr [options] regno value...\n' if write else 'Usage: rdmsr [options] regno\n')
        return 127
    try:
        reg, value = int(rest[0], 0), int(rest[1], 0) if write else 0
    except ValueError:
        io.err('%s: %s is not a number\n' % (args[0], rest[-1][:40]))
        return 127
    cpu = '0' if 'a' in flags else str(flags.get('p', '0'))
    if sh.uid:
        io.err('%s: open: Permission denied\n' % args[0])
        return 127
    if not cpu.isdigit() or int(cpu[:9]) >= sh.world.cores:
        io.err('%s: No CPU %s\n' % (args[0], cpu[:9]))
        return 2
    io.err('wrmsr: CPU %s cannot set MSR 0x%08x to 0x%016x\n' % (cpu, reg & 0xffffffff, value & (1 << 64) - 1) if write else 'rdmsr: CPU %s cannot read MSR 0x%08x\n' % (cpu, reg & 0xffffffff))
    return 4


@program('sshd', at='/usr/sbin')
def sshd(sh, args, io):
    if args[0][:1] != '/' and args[1:2] != ['-V']:
        io.err('sshd re-exec requires execution with an absolute path\n')
        return 255
    flags = options(args, 'fpohkCbcEgu')[0]
    if 'V' in flags or 'v' in flags:
        io.err('unknown option -- V\n%s, %s\nusage: sshd [-46DdeiqTt] [-C connection_spec] [-c host_cert_file]\n            [-E log_file] [-f config_file] [-g login_grace_time]\n            [-h host_key_file] [-o option] [-p port] [-u len]\n' % (sh.world.system.ssh, sh.world.system.openssl))
        return 1
    if sh.uid:
        io.err('sshd: no hostkeys available -- exiting.\n')
        return 1
    if 't' in flags:
        return 0
    if 'T' not in flags:
        io.err('Bind to port 22 on 0.0.0.0 failed: Address already in use.\nBind to port 22 on :: failed: Address already in use.\nCannot bind any address.\n')
        return 255
    said = dict(re.findall(r'(?m)^(\w+)[ \t]+(.*)$', sh.read('/etc/ssh/sshd_config')))
    said = {k.lower(): v.replace('\t', ' ') for k, v in said.items() if k not in ('Include', 'HostKey', 'AcceptEnv')}
    base = {'port': '22', 'addressfamily': 'any', 'listenaddress': '0.0.0.0:22', 'usepam': 'yes', 'logingracetime': '120', 'x11displayoffset': '10', 'maxauthtries': '6', 'maxsessions': '10', 'clientaliveinterval': '0', 'clientalivecountmax': '3', 'permitrootlogin': 'yes', 'pubkeyauthentication': 'yes',
            'passwordauthentication': 'yes', 'kbdinteractiveauthentication': 'no', 'x11forwarding': 'yes', 'strictmodes': 'yes', 'permitemptypasswords': 'no', 'compression': 'yes', 'gatewayports': 'no', 'usedns': 'no', 'allowtcpforwarding': 'yes', 'allowagentforwarding': 'yes', 'loglevel': 'INFO',
            'syslogfacility': 'AUTH', 'authorizedkeysfile': '.ssh/authorized_keys .ssh/authorized_keys2', 'pidfile': '/run/sshd.pid', 'maxstartups': '10:30:100', 'permittunnel': 'no', 'banner': 'none', 'subsystem': 'sftp /usr/lib/openssh/sftp-server'}
    io.out(''.join('%s %s\n' % x for x in {**base, **{k: v for k, v in said.items() if k in base}}.items()))


@program('getenforce', 'setenforce', 'sestatus', 'firewall-cmd', at='/usr/sbin', on='redhat')
def selinux(sh, args, io):
    if args[0] == 'getenforce':
        io.out('Permissive\n')
    elif args[0] == 'sestatus':
        io.out('SELinux status:                 enabled\nSELinuxfs mount:                /sys/fs/selinux\nSELinux root directory:         /etc/selinux\nLoaded policy name:             targeted\nCurrent mode:                   permissive\nMode from config file:          permissive\n'
               'Policy MLS status:              enabled\nPolicy deny_unknown status:     allowed\nMemory protection checking:     actual (secure)\nMax kernel policy version:      33\n')
    elif args[0] == 'firewall-cmd':
        if any('list' in a for a in args):
            io.out(f'public (active)\n  target: default\n  icmp-block-inversion: no\n  interfaces: {sh.world.system.iface}\n  sources: \n  services: cockpit dhcpv6-client dns http ldap ldaps samba smtp ssh\n  ports: \n  protocols: \n  forward: no\n  masquerade: no\n  forward-ports: \n  source-ports: \n  icmp-blocks: \n  rich rules: \n')
        else:
            io.out('running\n' if '--state' in args else 'success\n')
