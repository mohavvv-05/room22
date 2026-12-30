"""apt, dpkg, dnf and rpm: what is installed, and a believable "install".

Nothing is ever downloaded. When a visitor installs a program we know, the
fake version of it appears on their own copy of the disk, so they can use it.
"""
import re
import time

from .commands import COMMANDS, human, options, program, table
from .node import Node
from .systems import ABOUT, waiting

# Programs a visitor can "install": package -> (version, size in kB, commands)
SHOP = {
    'nmap': ('7.80+dfsg1-2build1', 5669, 'nmap'), 'htop': ('2.2.0-2build1', 228, 'htop'), 'git': ('1:2.25.1-1ubuntu3.14', 38444, 'git'), 'gcc': ('4:9.3.0-1ubuntu2', 51, 'gcc cc'), 'make': ('4.2.1-1.2', 393, 'make'),
    'build-essential': ('12.8ubuntu1.1', 20, 'gcc cc make'), 'netcat': ('1.206-1ubuntu1', 14, 'nc netcat'), 'ncat': ('7.80+dfsg1-2build1', 750, 'ncat'), 'telnet': ('0.17-41.2build1', 156, 'telnet'), 'screen': ('4.8.0-1ubuntu0.1', 1013, 'screen'),
    'tmux': ('3.0a-2ubuntu0.4', 696, 'tmux'), 'python3-pip': ('20.0.2-5ubuntu1.11', 1036, 'pip3 pip'), 'docker.io': ('24.0.7-0ubuntu2~20.04.1', 150000, 'docker'), 'sshpass': ('1.06-1', 32, 'sshpass'), 'lsof': ('4.93.2+dfsg-1ubuntu0.20.04.1', 451, 'lsof'),
    'tcpdump': ('4.9.3-4ubuntu0.3', 1176, 'tcpdump'), 'jq': ('1.6-1ubuntu0.20.04.1', 101, 'jq'), 'unzip': ('6.0-25ubuntu1.2', 593, 'unzip'), 'zip': ('3.0-11build1', 638, 'zip'), 'masscan': ('2:1.0.5+ds1-2', 612, 'masscan'), 'hydra': ('9.0-1build1', 958, 'hydra'),
    'proxychains4': ('4.14-1', 92, 'proxychains4'), 'redis-tools': ('5:5.0.7-2ubuntu0.1', 1876, 'redis-cli'), 'mariadb-client': ('1:10.3.39-0ubuntu0.20.04.2', 5876, 'mysql mysqldump mariadb'), 'cron': ('3.0pl1-136ubuntu1', 251, 'crontab'),
    'msr-tools': ('1.3-3', 40, 'wrmsr rdmsr'), 'curl': ('7.68.0-1ubuntu2.25', 411, 'curl'), 'wget': ('1.20.3-1ubuntu2.1', 948, 'wget'), 'cpulimit': ('2.6-1', 33, 'cpulimit'), 'dnsutils': ('1:9.18.30-0ubuntu0.20.04.2', 240, 'dig nslookup host'), 'net-tools': ('1.60+git20180626', 864, 'netstat ifconfig'),
}
OWNER = {c: p for p, (_, _, cs) in reversed(SHOP.items()) for c in cs.split()}
RED = {'nmap-ncat': 'ncat', 'python3-pip': 'python3-pip', 'epel-release': None, 'bind-utils': 'dnsutils', 'mariadb': 'mariadb-client'}


def hint(sh, name):
    """What Ubuntu says about a command that is not installed."""
    if '/' in name or not sh.tty or sh.world.system.name != 'Ubuntu' or not re.fullmatch(r'[\w.+-]{2,30}', name):
        return ''
    if name in OWNER:
        return "\nCommand '%s' not found, but can be installed with:\n\n%s %s\n\n" % (name, 'apt install' if sh.uid == 0 else 'sudo apt install', OWNER[name])
    if name == 'python':
        return "\nCommand 'python' not found, did you mean:\n\n  command 'python3' from deb python3\n  command 'python' from deb python-is-python3\n\n"
    return '%s: command not found\n' % name


def offer(sh, name):
    """(version, size, commands) of a package, with a version that fits this system."""
    version, size, commands = SHOP[name]
    if sh.world.system.id != 'ubuntu20':
        version = version.split('-')[0].split('+')[0] + {'ubuntu22': '-1ubuntu0.22.04.1', 'debian11': '-1+deb11u1', 'slim': '-1+deb11u1', 'rocky8': '-1.el8'}[sh.world.system.id]
    return version, size, commands


def have(sh):
    return {n: v for n, v in {**sh.world.packages, **sh.layer.extra}.items() if n not in sh.layer.gone}


def install(sh, name):
    """Put the fake programs of a package on this visitor's disk."""
    version, _, commands = offer(sh, name)
    sh.layer.extra[name] = version
    sh.layer.gone.discard(name)
    for c in commands.split():
        if c in COMMANDS and sh.layer.raw('/usr/bin/' + c) is None:
            sh.layer.put('/usr/bin/' + c, Node('f', '\x7fELF', 0o755, mtime=sh.now(), size=81920 + len(c) * 4096, cmd=c))


@program('apt', 'apt-get', 'aptitude', on='debian')
def apt(sh, args, io):
    flags, words = options(args, 'o')
    verb, names = (words[0], words[1:]) if words else ('', [])
    s, mirror = sh.world.system, 'http://archive.ubuntu.com/ubuntu' if sh.world.system.name == 'Ubuntu' else 'http://deb.debian.org/debian'
    if args[0] == 'apt' and io.o is not sh.normal:
        io.err('\nWARNING: apt does not have a stable CLI interface. Use with caution in scripts.\n\n')
    if verb == 'list':
        io.out('Listing... Done\n')
        known = have(sh)
        for n, v in known.items():
            if not names or any(re.fullmatch(x.replace('*', '.*')[:80], n) for x in names):
                if 'upgradable' not in flags:
                    io.out('%s/%s,now %s amd64 [installed]\n' % (n, s.codename, v))
                elif waiting([n]):
                    last = re.search(r'\d+$', v)
                    io.out('%s/%s-%s %s amd64 [upgradable from: %s]\n' % (n, s.codename, 'updates' if s.name == 'Ubuntu' else 'security', v[:last.start()] + str(int(last[0]) + 2) if last else v + '.1', v))
        return 0
    if verb in ('search', 'show', 'policy', 'cache'):
        for n in names:
            if n in SHOP or n in have(sh):
                v = offer(sh, n)[0] if n in SHOP else have(sh)[n]
                io.out('Package: %s\nVersion: %s\nPriority: optional\nSection: universe/net\nMaintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>\nDownload-Size: %d kB\n\n' % (n, v, SHOP.get(n, (0, 300))[1]) if verb == 'show' else '%s/%s %s amd64\n\n' % (n, s.codename, v))
            else:
                io.err('N: Unable to locate package %s\n' % n[:60])
        return 0
    if verb in ('', 'moo', 'help'):
        io.out('apt 2.0.10 (amd64)\nUsage: apt [options] command\n')
        return 0
    if sh.uid:
        io.err('E: Could not open lock file /var/lib/%s - open (13: Permission denied)\nE: Unable to acquire the dpkg frontend lock (/var/lib/dpkg/lock-frontend), are you root?\n' % ('apt/lists/lock' if verb == 'update' else 'dpkg/lock-frontend'))
        return 100
    if verb == 'update':
        for i, tail in enumerate(('', '-updates', '-security')):
            sh.delay += .35
            io.out('%s:%d %s %s%s InRelease%s\n' % ('Hit' if i == 0 else 'Get', i + 1, mirror, s.codename, tail, '' if i == 0 else ' [%d kB]' % (114 + 14 * i)))
        sh.delay += .9
        io.out('Fetched 242 kB in 1s (201 kB/s)\nReading package lists... Done\nBuilding dependency tree\nReading state information... Done\n%d packages can be upgraded. Run \'apt list --upgradable\' to see them.\n' % len(waiting(have(sh))))
        return 0
    if verb in ('upgrade', 'dist-upgrade', 'full-upgrade', 'autoremove', 'clean', 'autoclean'):
        sh.delay += .8
        io.out('Reading package lists... Done\nBuilding dependency tree\nReading state information... Done\nCalculating upgrade... Done\n0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n' if 'clean' not in verb else '')
        return 0
    if verb in ('install', 'remove', 'purge', 'reinstall'):
        sh.event('install', what=' '.join(names)[:200], how=verb)
        sh.delay += .6
        io.out('Reading package lists... Done\nBuilding dependency tree\nReading state information... Done\n')
        now = have(sh)
        if verb in ('remove', 'purge'):
            for n in names:
                if n in now:
                    sh.layer.gone.add(n)
                    io.out('The following packages will be REMOVED:\n  %s\n0 upgraded, 0 newly installed, 1 to remove and 33 not upgraded.\nRemoving %s (%s) ...\n' % (n, n, now[n]))
                    for c in SHOP.get(n, ('', 0, n))[2].split():
                        for folder in ('/usr/bin/', '/usr/sbin/'):
                            if sh.layer.raw(folder + c) is not None:
                                sh.layer.remove(folder + c)
                else:
                    io.out("Package '%s' is not installed, so not removed\n" % n)
            return 0
        lost = [n for n in names if n not in SHOP and n not in now]
        if lost:
            for n in lost:
                io.err('E: Unable to locate package %s\n' % n[:60])
            return 100
        new = [n for n in names if n not in now]
        for n in names:
            if n in now:
                io.out('%s is already the newest version (%s).\n' % (n, now[n]))
        if not new:
            io.out('0 upgraded, 0 newly installed, 0 to remove and 33 not upgraded.\n')
            return 0
        total = sum(SHOP[n][1] for n in new)
        io.out('The following NEW packages will be installed:\n  %s\n0 upgraded, %d newly installed, 0 to remove and 33 not upgraded.\nNeed to get %s kB of archives.\nAfter this operation, %s kB of additional disk space will be used.\n' % (' '.join(new), len(new), format(total, ','), format(total * 4, ',')))
        for i, n in enumerate(new, 1):
            sh.delay += .3 + min(3, SHOP[n][1] / 9000)
            io.out('Get:%d %s %s/universe amd64 %s amd64 %s [%s kB]\n' % (i, mirror, s.codename, n, offer(sh, n)[0], format(SHOP[n][1], ',')))
        io.out('Fetched %s kB in 1s (%s kB/s)\n' % (format(total, ','), format(total, ',')))
        for n in new:
            sh.delay += .25
            io.out('Selecting previously unselected package %s.\n(Reading database ... 108412 files and directories currently installed.)\nPreparing to unpack .../%s_%s_amd64.deb ...\nUnpacking %s (%s) ...\n' % (n, n, offer(sh, n)[0].split(':')[-1], n, offer(sh, n)[0]))
        for n in new:
            sh.delay += .3
            io.out('Setting up %s (%s) ...\n' % (n, offer(sh, n)[0]))
            install(sh, n)
        io.out('Processing triggers for man-db (2.9.1-1) ...\n')
        return 0
    io.err('E: Invalid operation %s\n' % verb[:40])
    return 100


@program('dpkg', 'dpkg-query', on='debian')
def dpkg(sh, args, io):
    flags, names = options(args, 'fW' if args[0] == 'dpkg-query' else 'f')
    now = have(sh)
    if 'l' in flags or 'list' in flags or 'W' in flags:
        picked = [(n, v) for n, v in now.items() if not names or any(re.fullmatch(re.escape(x).replace(r'\*', '.*'), n) for x in names)]
        if not picked:
            io.err('dpkg-query: no packages found matching %s\n' % names[0][:60])
            return 1
        io.out('Desired=Unknown/Install/Remove/Purge/Hold\n| Status=Not/Inst/Conf-files/Unpacked/halF-conf/Half-inst/trig-aWait/Trig-pend\n|/ Err?=(none)/Reinst-required (Status,Err: uppercase=bad)\n')
        rows = table([['||/ Name', 'Version', 'Architecture', 'Description']] + [['ii  ' + n, v, 'all' if n in ('adduser', 'ca-certificates', 'debconf', 'lsb-base', 'netbase', 'tzdata', 'ucf') else 'amd64', ABOUT.get(n, n.replace('-', ' '))] for n, v in picked], gap=1)
        head, _, rest = rows.partition('\n')
        cuts = [4] + [head.index(w) for w in ('Version', 'Architecture', 'Description')] + [head.index('Description') + 61]
        io.out(head + '\n+++-' + '-'.join('=' * (b - a - 1) for a, b in zip(cuts, cuts[1:])) + '\n' + rest)
    elif 's' in flags:
        for n in names:
            if n not in now:
                io.err("dpkg-query: package '%s' is not installed and no information is available\n" % n[:60])
                return 1
            io.out('Package: %s\nStatus: install ok installed\nPriority: optional\nArchitecture: amd64\nVersion: %s\n' % (n, now[n]))
    elif 'S' in flags or 'search' in flags:
        for n in names:
            path = sh.path(n) if n[:1] == '/' and sh.layer.get(n) else sh.find(n.rsplit('/', 1)[-1])
            if not path:
                io.err('dpkg-query: no path found matching pattern %s\n' % n[:80])
                return 1
            io.out('%s: %s\n' % (home(now, path), path))
    elif 'print-architecture' in flags:
        io.out('amd64\n')
    elif 'i' in flags and names:
        sh.event('install', what=' '.join(names)[:200], how='dpkg -i')
        io.err("dpkg: error processing archive %s (--install):\n cannot access archive: No such file or directory\n" % names[0] if sh.layer.get(names[0], sh.cwd) is None else "dpkg-deb: error: '%s' is not a Debian format archive\n" % names[0])
        return 1


@program('snap', on='ubuntu20 ubuntu22')
def snap(sh, args, io):
    if args[1:2] == ['list'] or len(args) < 2:
        io.out('Name    Version        Rev    Tracking       Publisher   Notes\ncore20  20241206       2434   latest/stable  canonical✓  base\nlxd     5.0.4-ce51224  24061  5.0/stable/…   canonical✓  -\nsnapd   2.67           23545  latest/stable  canonical✓  snapd\n')
    elif args[1:2] == ['install']:
        sh.event('install', what=' '.join(args[2:])[:200], how='snap')
        sh.delay += 3
        io.err('error: unable to contact snap store\n')
        return 1


@program('dnf', 'yum', on='redhat')
def dnf(sh, args, io):
    flags, words = options(args)
    verb, names = (words[0], words[1:]) if words else ('', [])
    now, asked = have(sh), 'y' in flags
    if verb == 'list':
        rows = [[n + '.' + arch(n), v, '@baseos' if sum(map(ord, n)) % 2 else '@appstream'] for n, v in now.items() if not [x for x in names if x != 'installed'] or n in names]
        io.out('Installed Packages\n' + table(rows, gap=4))
    elif verb == 'repolist':
        io.out('repo id                          repo name\nappstream                        Rocky Linux 8 - AppStream\nbaseos                           Rocky Linux 8 - BaseOS\nextras                           Rocky Linux 8 - Extras\n')
    elif sh.uid:
        io.err('Error: This command has to be run with superuser privileges (under the root user on most systems).\n')
        return 1
    elif verb in ('check-update', 'update', 'upgrade', 'makecache'):
        sh.delay += 1.8
        io.out('Last metadata expiration check: 0:41:12 ago on %s.\n' % time.strftime('%a %d %b %Y %I:%M:%S %p UTC', time.gmtime(sh.now() - 2472)) + ('Dependencies resolved.\nNothing to do.\nComplete!\n' if 'up' in verb and verb != 'check-update' else 'Metadata cache created.\n' if verb == 'makecache' else ''))
    elif verb in ('install', 'remove', 'erase'):
        sh.event('install', what=' '.join(names)[:200], how=verb)
        sh.delay += 1.2
        known = {n: RED.get(n, n) for n in names}
        lost = [n for n, p in known.items() if p is not None and p not in SHOP and n not in now]
        if verb == 'install' and lost:
            io.out('Last metadata expiration check: 0:41:12 ago.\n')
            io.err(''.join('No match for argument: %s\n' % n[:60] for n in lost) + 'Error: Unable to find a match: %s\n' % ' '.join(lost)[:200])
            return 1
        new = [n for n in names if n not in now] if verb == 'install' else [n for n in names if n in now]
        if not new:
            io.out('Package %s is already installed.\nDependencies resolved.\nNothing to do.\nComplete!\n' % names[0] if names and verb == 'install' else 'No packages marked for removal.\nDependencies resolved.\nNothing to do.\nComplete!\n')
            return 0
        io.out('Dependencies resolved.\n' + '=' * 80 + '\n Package             Architecture     Version                Repository      Size\n' + '=' * 80 + '\n%s:\n' % ('Installing' if verb == 'install' else 'Removing'))
        for n in new:
            p = SHOP.get(known[n] or '', ('1.0-1', 90, ''))
            io.out(' %-19s %-16s %-22s %-13s %6s\n' % (n, 'x86_64', p[0].split(':')[-1].split('-')[0] + '-1.el8', 'appstream', human(p[1] * 1024) + ' '))
            sh.delay += .9
            if verb == 'install':
                sh.layer.extra[n] = p[0].split(':')[-1].split('-')[0] + '-1.el8'
                sh.layer.gone.discard(n)
                if known[n] in SHOP:
                    install(sh, known[n])
            else:
                sh.layer.gone.add(n)
        io.out('\nTransaction Summary\n' + '=' * 80 + '\n%s  %d Package%s\n\n%sRunning transaction check\nTransaction check succeeded.\nRunning transaction\n%s\nComplete!\n' % (
            verb.title(), len(new), 's' * (len(new) > 1), '' if asked else 'Is this ok [y/N]: y\n', ''.join('  %-11s: %s-1.el8.x86_64  %d/%d\n' % ('Installing' if verb == 'install' else 'Erasing', n, i, len(new)) for i, n in enumerate(new, 1)) + '\n%s:\n  %s' % ('Installed' if verb == 'install' else 'Removed', '  '.join(new))))
    else:
        io.out('usage: dnf [options] COMMAND\n')


OWNED = {'/etc/ssh/sshd': 'openssh-server', '/etc/ssh/ssh_config': 'openssh-clients openssh-client', '/etc/ssh/': 'openssh-server', '/usr/sbin/sshd': 'openssh-server', '/usr/bin/ssh': 'openssh-clients openssh-client', '/usr/bin/scp': 'openssh-clients openssh-client', '/etc/pam.d': 'pam', '/etc/passwd': 'setup base-passwd', '/etc/group': 'setup base-passwd',
         '/etc/yum.repos.d': 'rocky-release', '/usr/bin/ps': 'procps-ng procps', '/usr/bin/top': 'procps-ng procps', '/usr/bin/free': 'procps-ng procps', '/usr/sbin/ip': 'iproute iproute2', '/usr/bin/ss': 'iproute iproute2', '/usr/sbin/ss': 'iproute iproute2', '/usr/bin/su': 'util-linux', '/usr/bin/mount': 'util-linux mount',
         '/usr/bin/find': 'findutils', '/usr/bin/xargs': 'findutils', '/usr/bin/awk': 'gawk mawk', '/usr/bin/passwd': 'passwd', '/usr/sbin/useradd': 'shadow-utils passwd', '/etc/login.defs': 'shadow-utils login', '/etc/crontab': 'crontabs cron', '/usr/bin/systemctl': 'systemd', '/etc/systemd': 'systemd', '/etc/logrotate': 'logrotate', '/etc/rsyslog': 'rsyslog',
         '/usr/bin/ldapsearch': 'openldap-clients', '/usr/bin/smbstatus': 'samba', '/usr/bin/testparm': 'samba-common-tools', '/etc/samba': 'samba-common', '/usr/sbin/anacron': 'cronie-anacron', '/etc/anacrontab': 'cronie-anacron', '/etc/cron.hourly/0anacron': 'cronie-anacron',
         '/usr/bin/mysql': 'mariadb-client-10.3 mariadb-client-10.5', '/usr/bin/mariadb': 'mariadb-client-10.3 mariadb-client-10.5', '/usr/bin/nvidia-smi': 'nvidia-utils-535'}


def arch(name):
    return 'noarch' if name in ('basesystem', 'ca-certificates', 'dnf', 'firewalld', 'rocky-release', 'selinux-policy', 'selinux-policy-targeted', 'setup', 'tzdata', 'yum', 'tuned', 'grub2-common') else 'x86_64'


def home(now, path):
    """The package a file belongs to."""
    base = path.rsplit('/', 1)[-1]
    known = next((p for start, names in OWNED.items() if path.startswith(start) for p in names.split() if p in now), None)
    return known or next((p for p in now if p.split('-')[0] == base), 'coreutils' if 'coreutils' in now else next(iter(now)))


@program('rpm', on='redhat')
def rpm(sh, args, io):
    flags, names = options(args)
    now = have(sh)
    if 'V' in flags and names:
        for n in names:
            io.out('package %s is not installed\n' % n[:60] if n not in now else 'S.5....T.  c /etc/ssh/sshd_config\n' if n == 'openssh-server' else '')
        return 1 if any(n not in now or n == 'openssh-server' for n in names) else 0
    if 'q' not in flags:
        return 1 if names else 0
    if 'a' in flags:
        io.out(''.join('%s-%s.%s\n' % (*x, arch(x[0])) for x in now.items() if not names or any(re.fullmatch(re.escape(n).replace(r'\*', '.*'), x[0]) for n in names)))
        return 0
    missing = 0
    for n in names:
        if 'f' in flags:
            pack = home(now, sh.path(n)) if sh.layer.get(n, sh.cwd) else None
            io.out('%s-%s.%s\n' % (pack, now[pack], arch(pack)) if pack else 'error: file %s: No such file or directory\n' % n)
        elif n in now:
            io.out('%s-%s.%s\n' % (n, now[n], arch(n)) if 'i' not in flags else 'Name        : %s\nVersion     : %s\nArchitecture: x86_64\nGroup       : Unspecified\nVendor      : Rocky Enterprise Software Foundation\n' % (n, now[n].split('-')[0]))
        else:
            io.out('package %s is not installed\n' % n[:60])
            missing = 1
    return missing


@program('pip3', 'pip', on='nowhere')
def pip(sh, args, io):
    words = options(args)[1]
    if words[:1] == ['install']:
        sh.event('install', what=' '.join(words[1:])[:200], how='pip')
        for n in words[1:6]:
            sh.delay += 1.1
            io.out('Collecting %s\n  Downloading %s-1.0.%d-py3-none-any.whl (%d kB)\n' % (n[:60], n[:60].replace('-', '_'), len(n), 20 + len(n) * 9))
        io.out('Installing collected packages: %s\nSuccessfully installed %s\n' % (', '.join(words[1:]), ' '.join(n + '-1.0.%d' % len(n) for n in words[1:])))
    elif words[:1] in (['list'], ['freeze']):
        io.out('Package    Version\n---------- -------\ncertifi    2019.11.28\npip        20.0.2\nrequests   2.22.0\nsetuptools 45.2.0\nurllib3    1.25.8\nwheel      0.34.2\n')

