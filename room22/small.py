"""Small commands that attackers asked for: tty, busybox, toybox, nvram.

"room22 gaps" shows which command or option comes next (see record.py). A
command that no real server has must stay unknown: attackers call words that
do not exist to see if we say yes to everything.
"""
import re
import textwrap
import time

from .commands import COMMANDS, options, program
from . import network          # the whole file: the two need each other

BUSYBOX = ('[ [[ acpid adjtimex ar arch arp arping ash awk basename bc blkdiscard blockdev brctl bunzip2 busybox bzcat bzip2 cal cat chgrp chmod chown chpasswd chroot chvt clear cmp cp cpio crond crontab cttyhack cut date dc dd '
           'deallocvt depmod devmem df diff dirname dmesg dnsdomainname dos2unix dpkg dpkg-deb du dumpkmap dumpleases echo ed egrep env expand expr factor fallocate false fatattr fdisk fgrep find fold free freeramdisk fsfreeze fstrim '
           'ftpget ftpput getopt getty grep groups gunzip gzip halt head hexdump hostid hostname httpd hwclock i2cdetect i2cdump i2cget i2cset id ifconfig ifdown ifup init insmod ionice ip ipcalc ipneigh kill killall klogd last less link '
           'linux32 linux64 linuxrc ln loadfont loadkmap logger login logname logread losetup ls lsmod lsscsi lzcat lzma lzop md5sum mdev microcom mkdir mkdosfs mke2fs mkfifo mknod mkpasswd mkswap mktemp modinfo modprobe more mount mt mv '
           'nameif nc netstat nl nologin nproc nsenter nslookup nuke od openvt partprobe paste patch pidof ping ping6 pivot_root poweroff printf ps pwd rdate readlink realpath reboot renice reset resume rev rm rmdir rmmod route rpm rpm2cpio '
           'run-init run-parts sed seq setkeycodes setpriv setsid sh sha1sum sha256sum sha512sum shred shuf sleep sort ssl_client start-stop-daemon stat strings stty svc svok swapoff swapon switch_root sync sysctl syslogd tac tail tar '
           'taskset tc tee telnet telnetd test tftp time timeout top touch tr traceroute traceroute6 true truncate tty tunctl ubirename udhcpc udhcpd uevent umount uname uncompress unexpand uniq unix2dos unlink unlzma unshare unxz unzip '
           'uptime usleep uudecode uuencode vconfig vi w watch watchdog wc wget which who whoami xargs xxd xz xzcat yes zcat').split()
TOYBOX = ('acpi arch ascii base64 basename blkid blockdev bunzip2 bzcat cal cat catv chattr chcon chgrp chmod chown chroot chrt chvt cksum clear cmp comm count cp cpio crc32 cut date devmem df dirname dmesg dnsdomainname dos2unix du echo '
          'egrep eject env expand factor fallocate false fgrep file find flock fmt free freeramdisk fsfreeze fstype fsync ftpget ftpput getconf grep groups gunzip halt head help hexedit hostname hwclock i2cdetect i2cdump i2cget i2cset iconv '
          'id ifconfig inotifyd insmod install ionice iorenice iotop kill killall killall5 link ln logger login logname losetup ls lsattr lsmod lspci lsusb makedevs mcookie md5sum microcom mix mkdir mkfifo mknod mkpasswd mkswap mktemp '
          'modinfo mount mountpoint mv nbd-client nc netcat netstat nice nl nohup nproc nsenter od oneit partprobe passwd paste patch pgrep pidof ping ping6 pivot_root pkill pmap poweroff printenv printf prlimit ps pwd pwdx readahead '
          'readlink realpath reboot renice reset rev rfkill rm rmdir rmmod sed seq setfattr setsid sha1sum shred sleep sntp sort split stat strings su swapoff swapon switch_root sync sysctl tac tail tar taskset tee test time timeout top '
          'touch true truncate tty tunctl ulimit umount uname uniq unix2dos unlink unshare uptime usleep uudecode uuencode uuidgen vconfig vmstat w watch wc which who whoami xargs xxd yes zcat').split()


@program('tty')
def tty(sh, args, io):
    if args[1:2] and args[1] not in ('-s', '--silent', '--quiet'):
        io.err("tty: %s '%s'\nTry 'tty --help' for more information.\n" % (('unrecognized option', args[1]) if args[1][:2] == '--' else ('invalid option --', args[1][1:2]) if args[1][:1] == '-' else ('extra operand', args[1])))
        return 2
    if len(args) < 2:
        io.out('/dev/pts/0\n' if sh.tty else 'not a tty\n')
    return int(not sh.tty)


@program('busybox')
def busybox(sh, args, io):
    if len(args) > 1:
        if args[1] in ('--list', '--list-full'):
            io.out(''.join(('bin/' if args[1][-1] == 'l' else '') + n + '\n' for n in BUSYBOX))
            return 0
        if args[1] == '--install':
            return 0
        if args[1] in BUSYBOX:
            if args[1] == 'wget':
                return sh.guard(network.busybox_wget, ['busybox wget', *args[2:]], io)
            if args[1] in COMMANDS:
                return sh.guard(COMMANDS[args[1]], args[1:], io)
            sh.event('gap', name='busybox ' + args[1], what='command')
            return 1
        io.err('%s: applet not found\n' % args[1][:80])
        return 127
    io.out('BusyBox v1.30.1 (Ubuntu 1:1.30.1-4ubuntu6.5) multi-call binary.\nBusyBox is copyrighted by many authors between 1998-2015.\nLicensed under GPLv2. See source distribution for detailed\ncopyright notices.\n\n'
           'Usage: busybox [function [arguments]...]\n   or: busybox --list[-full]\n   or: busybox --show SCRIPT\n   or: busybox --install [-s] [DIR]\n   or: function [arguments]...\n\n'
           '\tBusyBox is a multi-call binary that combines many common Unix\n\tutilities into a single executable.  Most people will create a\n\tlink to busybox for each function they wish to use and BusyBox\n\twill act like whatever it was invoked as.\n\n'
           'Currently defined functions:\n' + textwrap.indent(textwrap.fill(', '.join(BUSYBOX), 70, break_on_hyphens=False), '\t') + '\n\n')


@program('toybox', on='gpu files')
def toybox(sh, args, io):
    if len(args) < 2:
        io.out(textwrap.fill(' '.join(TOYBOX), 78, break_on_hyphens=False) + '\n')
    elif args[1] == '--version':
        io.out('toybox 0.8.2\n')
    elif args[1] in TOYBOX and args[1] in COMMANDS:
        return sh.guard(COMMANDS[args[1]], args[1:], io)
    else:
        io.err('toybox: Unknown command %s\n' % args[1][:80])
        return 127


@program('nvram', at='/usr/sbin', on='gpu files')
def nvram(sh, args, io):
    """The settings of a router. On a server the device behind it is missing."""
    io.err('nvram: cannot open /dev/nvram: No such device\n')
    return 1


UNITS = {'': 1, 'K': 1 << 10, 'M': 1 << 20, 'G': 1 << 30, 'T': 1 << 40, 'KB': 1000, 'MB': 10 ** 6, 'GB': 10 ** 9, 'KIB': 1 << 10, 'MIB': 1 << 20, 'GIB': 1 << 30}


@program('fallocate')
def fallocate(sh, args, io):
    """Makes a big empty file at once. Often the first step for swap space, for a miner."""
    flags, names = options(args, 'lo')
    size = re.fullmatch(r'(\d{1,12})([a-zA-Z]{0,3})', str(flags.get('l', flags.get('length', ''))))
    if not names or not size or size[2].upper() not in UNITS:
        io.err('fallocate: no filename specified\n' if not names else 'fallocate: no length argument specified\n' if not flags.get('l') else 'fallocate: invalid length value specified\n')
        return 1
    size = int(size[1]) * UNITS[size[2].upper()]
    from .system import filesystems
    free = min(f[2] - f[3] for f in filesystems(sh) if f[4] == '/') * 1024
    if size > free:
        io.err('fallocate: fallocate failed: No space left on device\n')
        return 1
    sh.store(sh.path(names[0]), '')
    sh.layer.change(sh.path(names[0]), size=size)


@program('at', 'batch', 'atq', 'atrm', on='ubuntu20 ubuntu22')
def at(sh, args, io):
    """A job for later. Like cron, a way to come back."""
    jobs = sh.layer.jobs
    flags, words = options(args, 'fqt')
    show = lambda n, when: '%d\t%s a %s\n' % (n, time.strftime('%a %b %e %H:%M:00 %Y', time.gmtime(when)), sh.user)
    if args[0] == 'atq' or 'l' in flags:
        io.out(''.join(show(n, when) for n, (when, _) in jobs.items()))
        return 0
    if args[0] == 'atrm' or 'd' in flags or 'r' in flags:
        for w in words:
            if jobs.pop(int(w) if w[:9].isdigit() else 0, None) is None:
                io.err('Cannot find jobid %s\n' % w[:20])
        return 0
    text = ' '.join(words)
    more = re.fullmatch(r'now\s*(?:\+\s*(\d{1,4})\s*(min|hour|day|week)\w*)?', text)
    clock = re.match(r'(\d{1,2}):?(\d\d)', text)
    if not more and not clock and text not in ('midnight', 'noon', 'teatime', 'tomorrow') and args[0] == 'at':
        io.err('Garbled time\n')
        return 1
    when = sh.now() + (int(more[1] or 0) * {'min': 60, 'hour': 3600, 'day': 86400, 'week': 604800}.get(more[2], 1) if more else 0)
    if clock:
        when = when // 86400 * 86400 + int(clock[1]) % 24 * 3600 + int(clock[2]) % 60 * 60
        when += 86400 if when < sh.now() else 0
    job = sh.read(str(flags['f'])) if 'f' in flags else io.stdin.all()
    if not job.strip():
        io.err('at: refusing to create job destined in the past\n' if clock else '')
        return 1
    if len(jobs) < 20:
        jobs[max(jobs, default=0) + 1] = when, job[:4000]
    sh.event('cron', text='at %s: %s' % (text[:60], job[:1000]))
    io.err('warning: commands will be executed using /bin/sh\njob %d at %s\n' % (max(jobs), time.strftime('%a %b %e %H:%M:00 %Y', time.gmtime(when))))
    return 0
