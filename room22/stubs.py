"""Commands every Ubuntu has and nearly nobody uses. They do as if.

Three kinds, all in tables, so that a new one is one line:

  RUN     runs another command (taskset -c 0 ./x): we take off the front
  SAY     has one honest answer about this machine
  SILENT  says nothing when it worked, and asks for something when it got nothing

What they were asked goes to the log as a "gap": "room22 gaps" shows which of
them attackers really use, and that one gets a real answer next (own.py).
"""
import re
import time

from .commands import COMMANDS, ONLY, options, program, table
from .node import DiskError, Node

# name: (options that take a word, words before the command, what it says without anything)
RUN = {
    'taskset': ('', 1, 'Usage: taskset [options] [mask | cpu-list] [pid|cmd [args...]]\n'), 'chrt': ('TPD', 1, 'Show or change the real-time scheduling attributes of a process.\n'), 'flock': ('wE', 1, 'flock: requires file descriptor, file or directory\n'), 'runuser': ('ugGcs', 0, 'runuser: no command was specified\n'),
    'unshare': ('SGRw', 0, ''), 'nsenter': ('tSGrw', 0, 'nsenter: no target PID specified for --all\n'), 'setarch': ('', 1, 'setarch: Not enough arguments\n'), 'linux64': ('', 0, ''), 'linux32': ('', 0, ''), 'numactl': ('CmNpi', 0, 'usage: numactl [--all | -a] [--interleave= | -i <nodes>] command args ...\n'), 'systemd-run': ('uptGE', 0, 'Command line to execute required.\n'),
    'ionice': ('cnpPu', 0, 'none: prio 0\n'), 'cpulimit': ('lpec', 0, 'Error: You must specify a cpu limit percentage\n'), 'setpriv': ('', 0, 'setpriv: No program specified\n'), 'prlimit': ('p', 0, ''), 'uuidd': ('', 0, ''), 'watchgnupg': ('', 0, ''), 'choom': ('np', 0, 'choom: no OOM score adjust value specified\n'), 'systemd-cat': ('tp', 0, ''), 'systemd-inhibit': ('', 0, ''),
}
SILENT = {name: text for names, text in {
    'mkfifo mknod': '{0}: missing operand\nTry \'{0} --help\' for more information.\n', 'newgrp sg pam-auth-update locale-gen update-locale update-ca-certificates update-initramfs depmod pwconv pwunconv grpconv grpunconv udevadm systemd-tmpfiles systemd-sysusers networkd-dispatcher setterm rtcwake fsfreeze logrotate dpkg-reconfigure debconf-set-selections apt-mark '
    'systemd-notify install-info mandb update-mime-database clear_console unicode_start unicode_stop': '', 'setcap': 'usage: setcap [-q] [-v] [-n <rootid>] (-r|-|<caps>) <filename> [ ... (-r|-|<capsN>) <filenameN> ]\n', 'mkswap wipefs swaplabel mke2fs mkfs mkfs.ext4 mkfs.ext3 mkfs.xfs tune2fs resize2fs e2fsck fsck fsck.ext4 badblocks dumpe2fs debugfs partprobe hdparm blockdev sfdisk cfdisk parted growpart losetup cryptsetup': '{0}: no device specified\n',
    'strip objcopy ranlib': "Usage: {0} <option(s)> in-file(s)\n", 'ar ld as': '{0}: no input files\n', 'patch': 'patch: **** Only garbage was found in the patch input.\n', 'gpgconf gpg-agent dirmngr': '', 'pivot_root switch_root': '{0}: bad usage\n', 'ip6tables-restore iptables-restore iptables-apply netfilter-persistent nft-restore ebtables arptables': '', 'ethtool': 'ethtool: bad command line argument(s)\nFor more information run ethtool -h\n', 'tc bridge': '',
    'ssh-copy-id': 'Usage: /usr/bin/ssh-copy-id [-h|-?|-f|-n] [-i [identity_file]] [-p port] [[-o <ssh -o options>] ...] [user@]hostname\n', 'start-stop-daemon': 'start-stop-daemon: need at least one of --exec, --pid, --ppid, --pidfile, --user or --name\n', 'rfkill eject setleds kbdrate mt openvt chvt deallocvt': '', 'swapon-show': ''}.items() for name in names.split()}
SBIN = set('chroot mkswap wipefs swaplabel mke2fs mkfs mkfs.ext4 mkfs.ext3 mkfs.xfs tune2fs resize2fs e2fsck fsck fsck.ext4 badblocks dumpe2fs debugfs partprobe hdparm blockdev sfdisk cfdisk parted losetup cryptsetup setcap getcap getpcaps ethtool tc bridge pam-auth-update update-locale locale-gen update-ca-certificates update-initramfs update-grub depmod '
           'pwconv pwunconv grpconv grpunconv pwck grpck vipw vigr visudo logrotate dpkg-reconfigure pivot_root switch_root start-stop-daemon nologin newusers chgpasswd groupmod runuser fstrim fsfreeze aa-status aa-teardown lvs vgs pvs lvdisplay vgdisplay pvdisplay netplan rtcwake iptables-restore ip6tables-restore iptables-apply ebtables arptables netfilter-persistent '
           'ldattach killall5 sulogin getty agetty tcptraceroute mklost+found unix_chkpwd iscsid'.split())


def gap(sh, args):
    sh.event('gap', name=args[0][:40], what='only pretends', how=' '.join(args)[:200])


def runner(sh, args, io):
    letters, before, empty = RUN[args[0]]
    rest, taken = args[1:], []
    while rest and rest[0][:1] == '-' and rest[0] != '-':
        a = rest.pop(0)
        taken.append(a)
        if a == '--':
            break
        if args[0] == 'choom' and a == '-n' and not rest:
            io.err("choom: option requires an argument -- 'n'\nTry 'choom --help' for more information.\n")
            return 1
        if a[:2] != '--' and a[-1] in letters and rest or args[0] == 'choom' and a == '-n':
            taken.append(rest.pop(0))
            if args[0] == 'runuser' and a == '-c':
                return sh.script(taken[-1], ['bash'], io)
    if any(re.fullmatch(r'-\w*p', a) for a in taken) and args[0] in ('taskset', 'chrt', 'ionice', 'prlimit'):       # it is about a program that runs already
        pid = next((w for w in reversed(rest + taken) if w.isdigit()), '')
        if not pid or not sh.process(int(pid[:9])):
            io.err('%s: failed to get pid %s\'s %s: No such process\n' % (args[0], pid or '?', 'affinity' if args[0] == 'taskset' else 'policy'))
            return 1
        full = '%x' % ((1 << sh.world.cores) - 1)
        if args[0] == 'taskset':
            io.out("pid %s's current affinity %s\n" % (pid, 'list: 0-%d' % (sh.world.cores - 1) if any('c' in a for a in taken) else 'mask: ' + full))
        elif args[0] == 'ionice' and not any(a[:2] in ('-c', '-n') for a in taken):
            io.out('none: prio 4\n')
        return 0
    rest = rest[before:]
    if args[0] == 'flock' and taken and '-c' in taken + rest:
        rest = ['sh', '-c'] + rest[rest.index('-c') + 1:] if '-c' in rest else rest
    if sh.uid and args[0] in ('unshare', 'nsenter', 'chrt', 'runuser'):
        io.err({'unshare': 'unshare: unshare failed: Operation not permitted\n', 'nsenter': 'nsenter: cannot open /proc/1/ns/ipc: Permission denied\n', 'runuser': 'runuser: may not be used by non-root users\n'}.get(args[0], 'chrt: failed to set pid 0\'s policy: Operation not permitted\n'))
        return 1
    if args[0] == 'systemd-run' and rest:
        io.err('Running as unit: run-r%s.service\n' % sh.world.hexes('run%d' % sh.current, 32))
    if args[0] == 'runuser' and rest:                        # runuser -u deploy -- id: like su, without a password
        user = next((b for a, b in zip(taken, taken[1:]) if a in ('-u', '-g')), 'root')
        import shlex
        return COMMANDS['su'](sh, ['su', user, '-c', shlex.join(rest)], io)
    if not rest:
        if args[0] in ('unshare', 'nsenter', 'linux64', 'linux32') and args[1:]:
            return 0
        (io.out if args[0] == 'ionice' else io.err)(empty)
        return int(bool(empty) and args[0] != 'ionice')
    return sh.call(rest, io)


def silent(sh, args, io):
    gap(sh, args)
    if len(args) < 2 and SILENT[args[0]]:
        io.err(SILENT[args[0]].replace('{0}', args[0]))
        return 1
    if args[0] in ('mkfifo', 'mknod'):
        for n in options(args, 'mZ')[1][:1 if args[0] == 'mknod' else 20]:
            sh.store(sh.path(n), '')
        return 0
    if args[0] in ('mkswap', 'mke2fs', 'mkfs', 'mkfs.ext4', 'mkfs.ext3', 'mkfs.xfs', 'wipefs', 'resize2fs', 'e2fsck', 'fsck', 'fsck.ext4', 'tune2fs') and options(args, 'LtbiINOUTEmc')[1]:
        name = options(args, 'LtbiINOUTEmc')[1][-1]
        n = sh.layer.get(name, sh.cwd)
        if n is None:
            io.err('%s: No such file or directory\n' % name if args[0] not in ('mkswap',) else 'mkswap: cannot open %s: No such file or directory\n' % name)
            return 1
        if n.kind == 'b':
            io.err('%s is mounted; will not make a filesystem here!\n' % name if args[0].startswith('mk') else '%s is mounted.\n%s: Cannot continue, aborting.\n' % (name, args[0]))
            return 1
        if args[0] == 'mkswap':
            io.out('Setting up swapspace version 1, size = %d KiB (%d bytes)\nno label, UUID=%s\n' % (n.length(sh) // 1024 - 4, n.length(sh) - 4096, sh.world.uuid[::-1][:8] + '-1b7e-4c55-a0f1-' + sh.world.uuid[24:]))
    return 0


def facts(sh, args, io):
    """The SAY table. Each answer comes from what the rest of the machine says too."""
    w, s, name, rest = sh.world, sh.world.system, args[0], [a for a in args[1:] if a[:1] != '-']
    fs = 'ext4' if s.family == 'debian' else 'xfs'
    if name == 'pmap':
        p = sh.process(int(rest[0])) if rest and rest[0].isdigit() else None
        return '%s:   %s\n%016x %6dK r-x-- %s\n%016x %6dK rw---   [ stack ]\n total %16dK\n' % (rest[0], p['cmd'], 0x55d0c4a00000, p['vsz'] // 2, p['cmd'].split()[0].rsplit('/', 1)[-1], 0x7ffd0c1f0000, 132, p['vsz']) if p else ('' if rest else None)
    if name == 'fuser':
        found = [p for p in w.ports if rest and rest[0].split('/')[0] == str(p[2])]
        return '%s: %21d\n' % (rest[0], found[0][4]) if found else '' if rest else None
    if name == 'mountpoint':
        if not rest:
            return None
        there = any(m[1] == sh.path(rest[0]) for m in w.mounts)
        sh.status = 0 if there else 32
        return '' if '-q' in args else '%s is %sa mountpoint\n' % (rest[0], '' if there else 'not ')
    if name == 'readelf' or name == 'objdump' or name == 'nm' or name == 'ldd':
        if not rest:
            return None
        n = sh.layer.get(rest[-1], sh.cwd)
        text = n.text(sh)[:8] if n is not None and n.kind == 'f' else ''
        if n is None:
            return ("readelf: Error: '%s': No such file\n" if name == 'readelf' else 'ldd: ./%s: No such file or directory\n' if name == 'ldd' else name + ": '%s': No such file\n") % rest[-1]
        if text[:4] != '\x7fELF':
            return '\tnot a dynamic executable\n' if name == 'ldd' else "readelf: Error: Not an ELF file - it has the wrong magic bytes at the start\n" if name == 'readelf' else '%s: %s: file format not recognized\n' % (name, rest[-1])
        if name == 'ldd':
            return '\tnot a dynamic executable\n' if n.tag == 'elf' else '\tlinux-vdso.so.1 (0x00007ffd5a9f2000)\n\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f3f2c1d4000)\n\t/lib64/ld-linux-x86-64.so.2 (0x00007f3f2c400000)\n'
        return 'ELF Header:\n  Magic:   7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 \n  Class:                             ELF64\n  Data:                              2\'s complement, little endian\n  Version:                           1 (current)\n  OS/ABI:                            UNIX - System V\n  Type:                              DYN (Shared object file)\n  Machine:                           Advanced Micro Devices X86-64\n' if name == 'readelf' else '\n%s:     file format elf64-x86-64\n\n' % rest[-1] if name == 'objdump' else 'nm: %s: no symbols\n' % rest[-1]
    if name == 'getcap':
        return ''.join('%s = cap_net_raw+ep\n' % n for n in rest if n.endswith('/ping'))
    if name in ('lvs', 'vgs', 'pvs', 'lvdisplay', 'vgdisplay', 'pvdisplay', 'coredumpctl', 'dmsetup'):
        return 'No devices found\n' if name == 'dmsetup' else ''
    if name == 'uuidgen':
        r = w.rng
        return '%08x-%04x-4%03x-a%03x-%012x\n' % (r.getrandbits(32), r.getrandbits(16), r.getrandbits(12), r.getrandbits(12), r.getrandbits(48))
    if name == 'hostid':
        return '%s\n' % w.hexes('hostid', 8)
    if name == 'logname':
        if not sh.tty:
            sh.status = 1
        return sh.user + '\n' if sh.tty else 'logname: no login name\n'
    if name == 'loginctl':
        return 'SESSION UID USER SEAT TTY  \n%7d %3d %s      %s\n\n1 sessions listed.\n' % (sh.session, sh.uid, sh.user, 'pts/0' if sh.tty else '')
    if name == 'networkctl':
        return 'IDX LINK TYPE     OPERATIONAL SETUP     \n  1 lo   loopback carrier     unmanaged \n  2 %s ether    routable    configured\n\n2 links listed.\n' % s.iface
    if name == 'resolvectl':
        return 'Global\n       LLMNR setting: no\nMulticastDNS setting: no\n  DNSOverTLS setting: no\n      DNSSEC setting: no\n    DNSSEC supported: no\n\nLink 2 (%s)\n      Current Scopes: DNS\n  Current DNS Server: %s3\n         DNS Servers: %s3\n          DNS Domain: borealine.internal\n' % (s.iface, w.net, w.net)
    if name == 'localectl':
        return '   System Locale: LANG=%s\n       VC Keymap: n/a\n      X11 Layout: us\n       X11 Model: pc105\n' % sh.vars.get('LANG', 'en_US.UTF-8')
    if name == 'runlevel':
        return 'N 5\n'
    if name == 'systemd-analyze':
        return 'Startup finished in 3.812s (kernel) + 14.905s (userspace) = 18.718s \ngraphical.target reached after 14.611s in userspace\n'
    if name == 'aa-status':
        return 'apparmor module is loaded.\n33 profiles are loaded.\n33 profiles are in enforce mode.\n0 profiles are in complain mode.\n2 processes have profiles defined.\n2 processes are in enforce mode.\n0 processes are in complain mode.\n' if s.name == 'Ubuntu' else 'apparmor module is loaded.\n6 profiles are loaded.\n'
    if name == 'update-alternatives':
        return 'editor                         auto     /usr/bin/vim.basic\npager                          auto     /usr/bin/less\n' if '--get-selections' in args else ''
    if name == 'apt-cache':
        return COMMANDS['apt'](sh, ['apt-get', 'policy' if rest[:1] == ['policy'] else 'show'] + rest[1:], io) or ''
    if name == 'apt-key':
        return '/etc/apt/trusted.gpg.d/ubuntu-keyring-2018-archive.gpg\n------------------------------------------------------\npub   rsa4096 2018-09-17 [SC]\nuid           [ unknown] Ubuntu Archive Automatic Signing Key (2018) <ftpmaster@ubuntu.com>\n\n'
    if name == 'cloud-init':
        return 'status: done\n' if rest[:1] == ['status'] else ''
    if name == 'showmount' or name == 'rpcinfo':
        return "clnt_create: RPC: Unable to receive\n" if name == 'showmount' else "rpcinfo: can't contact rpcbind: RPC: Remote system error - No such file or directory\n"
    if name == 'pwck' or name == 'grpck':
        return "user 'lp': directory '/var/spool/lpd' does not exist\nuser 'news': directory '/var/spool/news' does not exist\npwck: no changes\n" if name == 'pwck' else ''
    if name == 'ipcs':
        return '\n------ Message Queues --------\nkey        msqid      owner      perms      used-bytes   messages    \n\n------ Shared Memory Segments --------\nkey        shmid      owner      perms      bytes      nattch     status      \n\n------ Semaphore Arrays --------\nkey        semid      owner      perms      nsems     \n\n'
    if name == 'lslogins':
        rows = [[uid, n, sum(p['user'] == n for p in sh.everyone().values()), 0, 0, '', ''] for n, (uid, _) in sorted(sh.users.items(), key=lambda x: x[1][0])]
        return table([['UID', 'USER', 'PROC', 'PWD-LOCK', 'PWD-DENY', 'LAST-LOGIN', 'GECOS']] + rows, right={0, 2, 3, 4}, gap=1)
    if name == 'lsns':
        return table([['NS', 'TYPE', 'NPROCS', 'PID', 'USER', 'COMMAND']] + [[n, k, len(sh.everyone()) - 60, 1, 'root', '/sbin/init'] for n, k in ((4026531835, 'cgroup'), (4026531836, 'pid'), (4026531837, 'user'), (4026531838, 'uts'), (4026531839, 'ipc'), (4026531840, 'mnt'), (4026531992, 'net'))], right={0, 2, 3}, gap=1)
    if name == 'lsmem':
        return 'RANGE                                 SIZE  STATE REMOVABLE BLOCK\n0x0000000100000000-0x%016x %4dG online       yes  32-%d\n\nMemory block size:       128M\nTotal online memory:     %4dG\nTotal offline memory:      0B\n' % ((w.mem_kb // 1048576 + 5) * (1 << 30) - 1, w.mem_kb // 1048576 + 1, (w.mem_kb // 1048576 + 5) * 8 - 1, w.mem_kb // 1048576 + 1)
    if name == 'lshw':
        return '%s\n    description: Computer\n    product: Standard PC (i440FX + PIIX, 1996)\n    vendor: QEMU\n    width: 64 bits\n  *-core\n       description: Motherboard\n     *-memory\n          description: System memory\n          size: %dGiB\n     *-cpu\n          product: %s\n          vendor: %s\n          capacity: 2GHz\n          width: 64 bits\n' % (w.host, w.mem_kb // 1048576 + 1, w.cpu[0], 'Intel Corp.' if 'Intel' in w.cpu[1] else 'Advanced Micro Devices [AMD]')
    if name == 'slabtop':
        return ' Active / Total Objects (% used)    : 1182012 / 1240218 (95.3%)\n Active / Total Slabs (% used)      : 38112 / 38112 (100.0%)\n\n  OBJS ACTIVE  USE OBJ SIZE  SLABS OBJ/SLAB CACHE SIZE NAME                   \n288912 281220  97%    0.10K   7408       39     29632K buffer_head\n201012 188122  93%    0.19K   4786       42     38288K dentry\n'
    if name == 'pidstat':
        rows = sorted((p for p in sh.everyone().values() if p['cpu'] > 0), key=lambda p: p['pid'])
        now = time.strftime('%I:%M:%S %p', time.gmtime(sh.now()))
        return 'Linux %s (%s) \t%s \t_x86_64_\t(%d CPU)\n\n%s   UID       PID    %%usr %%system  %%guest   %%wait    %%CPU   CPU  Command\n' % (s.kernel, w.host, time.strftime('%m/%d/%Y', time.gmtime(sh.now())), w.cores, now) + ''.join('%s %5d %9d %7.2f    0.10    0.00    0.00 %7.2f %5d  %s\n' % (now, sh.users.get(p['user'], (0,))[0], p['pid'], p['cpu'], p['cpu'] + .1, p['pid'] % w.cores, p['cmd'].split()[0].rsplit('/', 1)[-1]) for p in rows)
    if name == 'ssh-agent':
        return 'SSH_AUTH_SOCK=/tmp/ssh-%s/agent.%d; export SSH_AUTH_SOCK;\nSSH_AGENT_PID=%d; export SSH_AGENT_PID;\necho Agent pid %d;\n' % (w.hexes('agent%d' % sh.current, 12), sh.current, sh.current + 1, sh.current + 1)
    if name == 'ssh-add':
        sh.status = 2
        return 'Could not open a connection to your authentication agent.\n'
    if name == 'ssh-keyscan':
        far = next((f for f in w.co.facts.values() if rest and rest[-1] in (f['host'], f['ip'])), None)
        return '# %s:22 SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.13\n%s %s\n' % (rest[-1], rest[-1], w.co.public_key('host-' + next(r for r, f in w.co.facts.items() if f is far), '').strip()) if far else '' if rest else None
    if name in ('traceroute', 'tracepath', 'mtr'):
        sh.event('outward', tool=name, target=' '.join(rest)[:200])
        sh.delay += 5
        return 'traceroute to %s (%s), 30 hops max, 60 byte packets\n 1  _gateway (%s1)  0.412 ms  0.388 ms  0.371 ms\n' % (rest[0], rest[0], w.net) + ''.join('%2d  * * *\n' % i for i in range(2, 8)) if rest else None
    if name == 'arping':
        return 'ARPING %s from %s %s\nSent 1 probes (1 broadcast(s))\nReceived 0 response(s)\n' % (rest[-1], w.ip, s.iface) if rest else None
    if name == 'visudo':
        return '/etc/sudoers: parsed OK\n/etc/sudoers.d/README: parsed OK\n' if '-c' in args else 'visudo: no editor found\n'
    if name == 'nologin':
        sh.status = 1
        return 'This account is currently not available.\n'
    if name == 'getopt':
        tail = args[args.index('--') + 1:] if '--' in args else rest[1:]
        return ' -- ' + ' '.join("'%s'" % t for t in tail) + '\n'
    if name == 'iconv':
        return io.stdin.all() if not [r for r in rest if sh.layer.get(r, sh.cwd)] else sh.read(next(r for r in rest if sh.layer.get(r, sh.cwd)))
    if name in ('expand', 'unexpand', 'pr', 'nroff', 'troff', 'col', 'colrm', 'ul'):
        text = ''.join(sh.read(r) for r in rest) if rest else io.stdin.all()
        return text.expandtabs(8) if name == 'expand' else text
    if name in ('gpg', 'gpgv'):
        return 'gpg: directory \'%s/.gnupg\' created\ngpg: keybox \'%s/.gnupg/pubring.kbx\' created\n' % (sh.home, sh.home) + ('' if not rest else 'gpg: can\'t open \'%s\': No such file or directory\n' % rest[-1] if sh.layer.get(rest[-1], sh.cwd) is None else 'gpg: no valid OpenPGP data found.\n')
    if name == 'run-parts':
        n = sh.path(rest[0]) if rest else ''
        return ''.join('%s/%s\n' % (rest[0], f) for f in sh.layer.list(n)) if rest and {'--test', '--list'} & set(args) else '' if rest else None
    if name == 'fstrim':
        return '%s: %d.%d GiB (%d bytes) trimmed\n' % (rest[-1] if rest else '/', 41, 2, 44238954496) if '-v' in args else ''
    if name == 'netplan':
        return '' if rest[:1] == ['apply'] else None
    if name == 'chroot':
        if not rest:
            return None
        n = sh.layer.get(rest[0], sh.cwd)
        if n is None or n.kind != 'd':
            return "chroot: cannot change root directory to '%s': No such file or directory\n" % rest[0]
        if sh.path(rest[0]) == '/':
            return sh.call(rest[1:], io) and '' or ''
        sh.status = 127
        return "chroot: failed to run command ‘%s’: No such file or directory\n" % (rest[1] if len(rest) > 1 else '/bin/bash')
    if name == 'groupmod' or name == 'newusers' or name == 'chgpasswd' or name == 'update-grub':
        return '' if name != 'update-grub' else 'Sourcing file `/etc/default/grub\'\nSourcing file `/etc/default/grub.d/init-select.cfg\'\nGenerating grub configuration file ...\nFound linux image: /boot/vmlinuz-%s\nFound initrd image: /boot/initrd.img-%s\ndone\n' % (s.kernel, s.kernel)
    if name == 'sum':
        text = (sh.read(rest[0]) if rest else io.stdin.all()).encode('utf-8', 'surrogateescape')
        n = 0
        for b in text:
            n = (n >> 1) + ((n & 1) << 15) + b & 0xffff
        return '%05d %5d%s\n' % (n, -(-len(text) // 1024), ' ' + rest[0] if len(rest) > 1 else '')
    if name in ('whatis', 'apropos'):
        return ''.join('%s: nothing appropriate.\n' % r for r in rest[:5]) or None
    if name == 'csplit':
        return None if len(rest) < 2 else '%d\n' % len(sh.read(rest[0]))
    if name == 'ed':
        return None if not rest else '%d\n' % len(sh.read(rest[0])) if sh.layer.get(rest[0], sh.cwd) else '%s: No such file or directory\n' % rest[0]
    return ''


SAY = {'whatis': 'whatis what?\n', 'apropos': 'apropos what?\n', 'csplit': "csplit: missing operand\nTry 'csplit --help' for more information.\n", 'ed': '', 'whiptail': 'Box options: \n\t--msgbox <text> <height> <width>\n\t--yesno  <text> <height> <width>\n', 'pmap': 'Usage:\n pmap [options] PID [PID ...]\n', 'fuser': 'No process specification given\n', 'mountpoint': 'mountpoint: bad usage\nTry \'mountpoint --help\' for more information.\n', 'readelf': 'Usage: readelf <option(s)> elf-file(s)\n', 'objdump': 'Usage: objdump <option(s)> <file(s)>\n', 'nm': "nm: 'a.out': No such file\n", 'ldd': "ldd: missing file arguments\nTry `ldd --help' for more information.\n",
       'traceroute': 'Usage:\n  traceroute [ -46dFITnreAUDV ] host [ packetlen ]\n', 'tracepath': '\nUsage\n  tracepath [options] <destination>\n', 'mtr': 'mtr: Failure to open pipe\n', 'arping': 'Usage: arping [-fqbDUAV] [-c count] [-w deadline] [-s source] -I interface destination\n', 'ssh-keyscan': 'usage: ssh-keyscan [-46cDHv] [-f file] [-p port] [-T timeout] [-t type]\n\t\t   [host | addrlist namelist]\n',
       'run-parts': 'run-parts: missing operand\nTry `run-parts --help\' for more information.\n', 'chroot': 'chroot: missing operand\nTry \'chroot --help\' for more information.\n', 'netplan': 'usage: /usr/sbin/netplan  [-h] [--debug]  ...\n/usr/sbin/netplan: error: the following arguments are required: command\n'} | dict.fromkeys(
    'sum chfn tzselect getcap lvs vgs pvs lvdisplay vgdisplay pvdisplay dmsetup uuidgen hostid logname loginctl networkctl resolvectl localectl runlevel systemd-analyze aa-status update-alternatives apt-cache apt-key cloud-init pwck grpck ipcs lslogins lsns lsmem lshw slabtop pidstat ssh-agent ssh-add visudo nologin getopt iconv expand unexpand pr gpg gpgv fstrim groupmod newusers chgpasswd update-grub coredumpctl'.split(), '')
OUTPUT_ONLY = {'apt-cache'}


def say(sh, args, io):
    gap(sh, args)
    sh.status = 0
    try:
        text = facts(sh, args, io)
    except DiskError as e:
        io.err('%s: %s\n' % (args[0], e))
        return 1
    if text is None:
        io.err(SAY[args[0]])
        return 1
    wrong = sh.status or bool(re.match(r'(?:[\w-]+: )(?:.*)(?:No such file|not recognized|cannot change|Error)', text))
    (io.err if wrong and args[0] not in ('mountpoint', 'nologin') else io.out)(text)
    return sh.status or int(wrong)


UTIL = set('taskset chrt flock runuser unshare nsenter setarch linux64 linux32 ionice setpriv prlimit choom mkswap wipefs swaplabel mkfs fsck blockdev sfdisk cfdisk losetup setterm rtcwake fsfreeze rfkill eject pivot_root switch_root uuidgen mountpoint ipcs lslogins lsns lsmem fstrim getopt col colrm ul nologin'.split())


def known(func):
    """--help and --version first: many people and programs start with them."""
    def work(sh, args, io):
        if args[1:2] == ['--version'] or args[1:2] == ['-V'] and args[0] in UTIL:
            io.out('%s from util-linux %s\n' % (args[0], {'ubuntu20': '2.34', 'ubuntu22': '2.37.2', 'rocky8': '2.32.1'}.get(sh.world.system.id, '2.36.1')) if args[0] in UTIL else '%s %s\n' % (args[0], sh.world.system.systemd if 'ctl' in args[0] or 'systemd' in args[0] else '1.0'))
            return 0
        if args[1:2] == ['--help']:
            io.out('\nUsage:\n %s [options]%s\n\nOptions:\n -h, --help     display this help\n -V, --version  display version\n\nFor more details see %s(1).\n' % (args[0], ' <program> [<argument>...]' if args[0] in RUN else '', args[0]))
            return 0
        return func(sh, args, io)
    return work


runner, silent, say = known(runner), known(silent), known(say)
program(*[n for n in RUN if n != 'runuser'])(runner)
program('runuser', at='/usr/sbin')(runner)
program(*[n for n in SILENT if n not in SBIN])(silent)
program(*[n for n in SILENT if n in SBIN], at='/usr/sbin')(silent)
program(*[n for n in SAY if n not in SBIN])(say)
program(*[n for n in SAY if n in SBIN], at='/usr/sbin')(say)
for n in 'apt-cache apt-key apt-mark dpkg-reconfigure debconf-set-selections update-ca-certificates update-initramfs update-grub update-alternatives update-locale locale-gen pam-auth-update start-stop-daemon aa-status aa-teardown run-parts clear_console install-info ssh-copy-id netfilter-persistent'.split():
    ONLY[n] = {'debian'}
for n in ('netplan', 'cloud-init', 'networkctl', 'networkd-dispatcher'):
    ONLY[n] = {'ubuntu20', 'ubuntu22'}
