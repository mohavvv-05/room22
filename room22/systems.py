"""Four Linux systems, described once.

Every command, file and banner reads these facts, so a machine never says
"Debian" in one place and "Ubuntu" in another.
"""
import calendar
import time


class System:
    def __init__(self, **facts):
        self.__dict__.update(facts)


UBUNTU20 = System(
    id='ubuntu20', family='debian', name='Ubuntu', version='20.04', pretty='Ubuntu 20.04.6 LTS', codename='focal', debian='bullseye/sid',
    kernel='5.4.0-216-generic', build='#236-Ubuntu SMP Fri Apr 11 19:53:21 UTC 2025',
    built_by='(buildd@lcy02-amd64-031) (gcc version 9.4.0 (Ubuntu 9.4.0-1ubuntu1~20.04.2))',
    ssh='OpenSSH_8.2p1 Ubuntu-4ubuntu0.13', openssl='OpenSSL 1.1.1f  31 Mar 2020', bash='5.0.17', python='3.8.10', perl='5.30.0', glibc=(2, 31),
    sudo='1.8.31', apache='Apache/2.4.41 (Ubuntu)', nginx='nginx/1.18.0 (Ubuntu)', vim='8.1', nano='4.8', curl='7.68.0', wget='1.20.3', git='2.25.1', systemd='245',
    admins='sudo', admin_gid=27, first_user='ubuntu', iface='eth0', auth_log='auth.log', main_log='syslog')

UBUNTU22 = System(
    id='ubuntu22', family='debian', name='Ubuntu', version='22.04', pretty='Ubuntu 22.04.5 LTS', codename='jammy', debian='bookworm/sid',
    kernel='5.15.0-139-generic', build='#149-Ubuntu SMP Fri Apr 11 22:06:13 UTC 2025',
    built_by='(buildd@lcy02-amd64-067) (gcc (Ubuntu 11.4.0-1ubuntu1~22.04) 11.4.0, GNU ld (GNU Binutils for Ubuntu) 2.38)',
    ssh='OpenSSH_8.9p1 Ubuntu-3ubuntu0.13', openssl='OpenSSL 3.0.2 15 Mar 2022 (Library: OpenSSL 3.0.2 15 Mar 2022)', bash='5.1.16', python='3.10.12', perl='5.34.0',
    glibc=(2, 35), sudo='1.9.9', apache='Apache/2.4.52 (Ubuntu)', nginx='nginx/1.18.0 (Ubuntu)', vim='8.2', nano='6.2', curl='7.81.0', wget='1.21.2', git='2.34.1', systemd='249',
    admins='sudo', admin_gid=27, first_user='ubuntu', iface='ens18', auth_log='auth.log', main_log='syslog')

DEBIAN11 = System(
    id='debian11', family='debian', name='Debian GNU/Linux', version='11', pretty='Debian GNU/Linux 11 (bullseye)', codename='bullseye', debian='11.11',
    kernel='5.10.0-34-amd64', build='#1 SMP Debian 5.10.234-1 (2025-02-24)',
    built_by='(debian-kernel@lists.debian.org) (gcc-10 (Debian 10.2.1-6) 10.2.1 20210110, GNU ld (GNU Binutils for Debian) 2.35.2)',
    ssh='OpenSSH_8.4p1 Debian-5+deb11u5', openssl='OpenSSL 1.1.1w  11 Sep 2023', bash='5.1.4', python='3.9.2', perl='5.32.1', glibc=(2, 31),
    sudo='1.9.5p2', apache='Apache/2.4.62 (Debian)', nginx='nginx/1.18.0', vim='8.2', nano='5.4', curl='7.74.0', wget='1.21', git='2.30.2', systemd='247',
    admins='sudo', admin_gid=27, first_user='debian', iface='ens192', auth_log='auth.log', main_log='syslog')

ROCKY8 = System(
    id='rocky8', family='redhat', name='Rocky Linux', version='8.10', pretty='Rocky Linux 8.10 (Green Obsidian)', codename='Green Obsidian', debian=None,
    kernel='4.18.0-553.el8_10.x86_64', build='#1 SMP Fri May 24 13:05:10 UTC 2024',
    built_by='(mockbuild@iad1-prod-build001.bld.equ.rockylinux.org) (gcc version 8.5.0 20210514 (Red Hat 8.5.0-22) (GCC))',
    ssh='OpenSSH_8.0', openssl='OpenSSL 1.1.1k  FIPS 25 Mar 2021', bash='4.4.20', python='3.6.8', perl='5.26.3', glibc=(2, 28),
    sudo='1.9.5p2', apache='Apache/2.4.37 (Rocky Linux)', nginx='nginx/1.14.1', vim='8.0', nano='2.9.8', curl='7.61.1', wget='1.19.5', git='2.43.5', systemd='239',
    admins='wheel', admin_gid=10, first_user='rocky', iface='ens192', auth_log='secure', main_log='messages')

SLIM = System(**{**DEBIAN11.__dict__, 'id': 'slim', 'iface': 'eth0'})       # the inside of a container
# The small box behind the Telnet door (router.py)
ROUTER = System(**{**DEBIAN11.__dict__, 'id': 'router', 'family': 'busybox', 'name': 'BusyBox', 'pretty': 'Linux', 'kernel': '5.10.176', 'build': '#0 SMP Mon Mar 11 08:24:17 2024', 'glibc': None, 'iface': 'br0',
                   'built_by': '(build@buildd) (x86_64-buildroot-linux-musl-gcc (Buildroot 2023.02) 11.3.0, GNU ld (GNU Binutils) 2.38)', 'busybox': 'v1.36.1 (2024-03-11 08:24:17 UTC)'})

# What is installed: name -> version. Used by dpkg, apt, rpm and dnf.
BASE = {
    'debian': 'adduser apt base-files base-passwd bash bsdutils ca-certificates coreutils cron curl dash debconf dbus diffutils dpkg e2fsprogs file findutils gpgv grep gzip '
              'hostname ifupdown init iproute2 iptables iputils-ping kmod less libc-bin libc6 libpam-modules libssl1.1 login logrotate lsb-base mawk mount nano net-tools '
              'netbase openssh-client openssh-server openssl passwd perl procps python3 rsyslog sed sudo systemd sysvinit-utils tar tmux tzdata ucf udev util-linux vim wget xz-utils zlib1g',
    'redhat': 'audit authselect basesystem bash bind-utils ca-certificates chrony coreutils cronie cryptsetup-libs curl dbus dnf dracut e2fsprogs filesystem findutils firewalld '
              'gawk glibc grep grub2-common gzip hostname iproute iptables iputils kernel kmod less libselinux libselinux-utils logrotate NetworkManager nano net-tools '
              'openssh openssh-clients openssh-server openssl pam passwd perl-interpreter platform-python polkit procps-ng python36 rocky-release rpm rsyslog sed selinux-policy '
              'selinux-policy-targeted setup shadow-utils sssd sudo systemd tar tuned tzdata util-linux vim-minimal wget which xz yum zlib',
}


# The versions people know by heart. (Ubuntu 20.04, Ubuntu 22.04, Debian 11)
REAL = {k: v.split() for k, v in {
    'adduser': '3.118ubuntu2 3.118ubuntu5 3.118+deb11u1', 'apt': '2.0.10 2.4.13 2.2.4', 'base-files': '11ubuntu5.8 12ubuntu4.7 11.1+deb11u11', 'base-passwd': '3.5.47 3.5.52build1 3.5.51', 'bash': '5.0-6ubuntu1.2 5.1-6ubuntu1.1 5.1-2+deb11u1',
    'bsdutils': '1:2.34-0.1ubuntu9.6 1:2.37.2-4ubuntu3.4 1:2.36.1-8+deb11u2', 'coreutils': '8.30-3ubuntu2 8.32-4.1ubuntu1.2 8.32-4+b1', 'cron': '3.0pl1-136ubuntu1 3.0pl1-137ubuntu3 3.0pl1-137', 'dash': '0.5.10.2-6 0.5.11+git20210903+really0.5.11-1build2 0.5.11+git20200708+dd9ef66-5',
    'debconf': '1.5.73 1.5.79ubuntu1 1.5.77', 'dbus': '1.12.16-2ubuntu2.3 1.12.20-2ubuntu4.1 1.12.28-0+deb11u1', 'diffutils': '1:3.7-3 1:3.8-0ubuntu2 1:3.7-5', 'dpkg': '1.19.7ubuntu3.2 1.21.1ubuntu2.3 1.20.13', 'file': '1:5.38-4 1:5.41-3ubuntu0.1 1:5.39-3+deb11u1',
    'findutils': '4.7.0-1ubuntu1 4.8.0-1ubuntu3 4.8.0-1', 'grep': '3.4-1 3.7-1build1 3.6-1+deb11u1', 'gzip': '1.10-0ubuntu4.1 1.10-4ubuntu4.1 1.10-4+deb11u1', 'hostname': '3.23 3.23ubuntu2 3.23', 'iproute2': '5.5.0-1ubuntu1 5.15.0-1ubuntu2 5.10.0-4',
    'iptables': '1.8.4-3ubuntu2.1 1.8.7-1ubuntu5.2 1.8.7-1', 'less': '551-1ubuntu0.3 590-1ubuntu0.22.04.3 551-2+deb11u2', 'libc6': '2.31-0ubuntu9.17 2.35-0ubuntu3.9 2.31-13+deb11u11', 'libc-bin': '2.31-0ubuntu9.17 2.35-0ubuntu3.9 2.31-13+deb11u11',
    'login': '1:4.8.1-1ubuntu5.20.04.5 1:4.8.1-2ubuntu2.2 1:4.8.1-1', 'logrotate': '3.14.0-4ubuntu3 3.19.0-1ubuntu1.1 3.18.0-2+deb11u2', 'mount': '2.34-0.1ubuntu9.6 2.37.2-4ubuntu3.4 2.36.1-8+deb11u2', 'nano': '4.8-1ubuntu1.1 6.2-1ubuntu0.1 5.4-2+deb11u3',
    'openssh-client': '1:8.2p1-4ubuntu0.13 1:8.9p1-3ubuntu0.13 1:8.4p1-5+deb11u5', 'openssh-server': '1:8.2p1-4ubuntu0.13 1:8.9p1-3ubuntu0.13 1:8.4p1-5+deb11u5', 'openssl': '1.1.1f-1ubuntu2.24 3.0.2-0ubuntu1.19 1.1.1w-0+deb11u3',
    'passwd': '1:4.8.1-1ubuntu5.20.04.5 1:4.8.1-2ubuntu2.2 1:4.8.1-1', 'procps': '2:3.3.16-1ubuntu2.4 2:3.3.17-6ubuntu2.1 2:3.3.17-5', 'python3': '3.8.2-0ubuntu2 3.10.6-1~22.04.1 3.9.2-3', 'sudo': '1.8.31-1ubuntu1.5 1.9.9-1ubuntu2.5 1.9.5p2-3+deb11u2',
    'ca-certificates': '20240203~20.04.1 20240203~22.04.1 20210119', 'curl': '7.68.0-1ubuntu2.25 7.81.0-1ubuntu1.20 7.74.0-1.3+deb11u14', 'e2fsprogs': '1.45.5-2ubuntu1.2 1.46.5-2ubuntu1.2 1.46.2-2+deb11u1', 'gpgv': '2.2.19-3ubuntu2.4 2.2.27-3ubuntu2.3 2.2.27-2+deb11u2',
    'ifupdown': '0.8.35ubuntu1 0.8.36+nmu1ubuntu3.1 0.8.36', 'init': '1.57 1.62 1.60', 'iputils-ping': '3:20190709-3 3:20211215-1 3:20210202-1', 'kmod': '27-1ubuntu2.1 29-1ubuntu1 28-1', 'libpam-modules': '1.3.1-5ubuntu4.7 1.4.0-11ubuntu2.5 1.4.0-9+deb11u1',
    'libssl1.1': '1.1.1f-1ubuntu2.24 1.1.1f-1ubuntu2.24 1.1.1w-0+deb11u3', 'libssl3': '3.0.2-0ubuntu1.19 3.0.2-0ubuntu1.19 3.0.2', 'lsb-base': '11.1.0ubuntu2 11.1.0ubuntu4 11.1.0', 'mawk': '1.3.4.20200120-2 1.3.4.20200120-3 1.3.4.20200120-2', 'net-tools': '1.60+git20180626.aebd88e-1ubuntu1 1.60+git20181103.0eebece-1ubuntu5 1.60+git20181103.0eebece-1',
    'netbase': '6.1 6.3 6.2', 'perl': '5.30.0-9ubuntu0.5 5.34.0-3ubuntu1.4 5.32.1-4+deb11u4', 'rsyslog': '8.2001.0-1ubuntu1.3 8.2112.0-2ubuntu2.2 8.2102.0-2+deb11u1', 'sed': '4.7-1 4.8-1ubuntu2 4.7-1', 'systemd': '245.4-4ubuntu3.24 249.11-0ubuntu3.16 247.3-7+deb11u6', 'udev': '245.4-4ubuntu3.24 249.11-0ubuntu3.16 247.3-7+deb11u6',
    'sysvinit-utils': '2.96-2.1ubuntu1 3.01-1ubuntu1 2.96-7+deb11u1', 'tmux': '3.0a-2ubuntu0.4 3.2a-4ubuntu0.2 3.1c-1+deb11u1', 'ucf': '3.0038+nmu1 3.0043 3.0043', 'vim': '2:8.1.2269-1ubuntu5.32 2:8.2.3995-1ubuntu2.24 2:8.2.2434-3+deb11u3', 'wget': '1.20.3-1ubuntu2.1 1.21.2-2ubuntu1.1 1.21-1+deb11u2',
    'xz-utils': '5.2.4-1ubuntu1.1 5.2.5-2ubuntu1 5.2.5-2.1~deb11u1', 'zlib1g': '1:1.2.11.dfsg-2ubuntu1.5 1:1.2.11.dfsg-2ubuntu9.2 1:1.2.11.dfsg-2+deb11u2',
    'tar': '1.30+dfsg-7ubuntu0.20.04.4 1.34+dfsg-1ubuntu0.1.22.04.2 1.34+dfsg-1+deb11u1', 'tzdata': '2025b-0ubuntu0.20.04.1 2025b-0ubuntu0.22.04.1 2025b-0+deb11u1', 'util-linux': '2.34-0.1ubuntu9.6 2.37.2-4ubuntu3.4 2.36.1-8+deb11u2',
}.items()}

# Rocky Linux 8.10
ROCKY = dict(x.split('=') for x in '''
audit=3.1.2-1.el8_10.1 authselect=1.2.6-2.el8 basesystem=11-5.el8 bash=4.4.20-5.el8 bind-utils=9.11.36-16.el8_10.4 ca-certificates=2024.2.69_v8.0.303-80.0.el8_10 chrony=4.5-2.el8_10 coreutils=8.30-15.el8 cronie=1.5.2-10.el8 cryptsetup-libs=2.3.7-7.el8
curl=7.61.1-34.el8_10.3 dbus=1.12.8-26.el8 dnf=4.7.0-20.el8 dracut=049-233.git20240115.el8 e2fsprogs=1.45.6-5.el8 filesystem=3.8-6.el8 findutils=4.6.0-23.el8_10 firewalld=0.9.11-9.el8_10 gawk=4.2.1-4.el8 glibc=2.28-251.el8_10.16 grep=3.1-6.el8
grub2-common=2.02-160.el8_10.rocky.0.1 gzip=1.9-13.el8_5 hostname=3.20-6.el8 iproute=6.2.0-6.el8_10 iptables=1.8.5-11.el8_9 iputils=20180629-11.el8 kmod=25-20.el8 less=530-3.el8_10 libselinux=2.9-9.el8_10 libselinux-utils=2.9-9.el8_10
logrotate=3.14.0-6.el8 NetworkManager=1.40.16-19.el8_10 nano=2.9.8-3.el8_10 net-tools=2.0-0.52.20160912git.el8 openssh=8.0p1-25.el8_10 openssh-clients=8.0p1-25.el8_10 openssh-server=8.0p1-25.el8_10 openssl=1.1.1k-14.el8_6 pam=1.3.1-36.el8_10
passwd=0.80-4.el8 perl-interpreter=5.26.3-422.el8 platform-python=3.6.8-69.el8_10.rocky.0 polkit=0.115-15.el8_10.2 procps-ng=3.3.15-14.el8 python36=3.6.8-39.module+el8.10.0+1592+61442852 rocky-release=8.10-1.9.el8 rpm=4.14.3-32.el8_10 rsyslog=8.2102.0-15.el8_10.1
sed=4.5-5.el8 selinux-policy=3.14.3-139.el8_10.1 selinux-policy-targeted=3.14.3-139.el8_10.1 setup=2.12.2-9.el8 shadow-utils=4.6-22.el8 sssd=2.9.4-5.el8_10.1 sudo=1.9.5p2-1.el8_10.1 systemd=239-82.el8_10.5 tar=1.30-9.el8 tuned=2.22.1-6.el8_10
tzdata=2025b-1.el8 util-linux=2.32.1-46.el8 vim-minimal=8.0.1763-19.el8_6.4 wget=1.19.5-12.el8_10 which=2.21-20.el8 xz=5.2.4-4.el8_6 yum=4.7.0-20.el8 zlib=1.2.11-25.el8'''.split())

# What "dpkg -l" says about each one.
ABOUT = dict(x.split('=') for x in '''adduser=add and remove users and groups;apt=commandline package manager;base-files=base system miscellaneous files;base-passwd=base system master password and group files;bash=GNU Bourne Again SHell;bsdutils=basic utilities from 4.4BSD-Lite;ca-certificates=Common CA certificates;coreutils=GNU core utilities
cron=process scheduling daemon;curl=command line tool for transferring data with URL syntax;dash=POSIX-compliant shell;debconf=system configuration tool for package management;dbus=simple interprocess messaging system (daemon and utilities);diffutils=file comparison utilities;dpkg=package management system;e2fsprogs=ext2/ext3/ext4 file system utilities
file=Recognize the type of data in a file using "magic" numbers;findutils=utilities for finding files--find, xargs;gpgv=GNU privacy guard - signature verification tool;grep=GNU grep, egrep and fgrep;gzip=GNU compression utilities;hostname=utility to set/show the host name or domain name;ifupdown=high level tools to configure network interfaces;init=metapackage ensuring an init system is installed
iproute2=networking and traffic control tools;iptables=administration tools for packet filtering and NAT;iputils-ping=Tools to test the reachability of network hosts;kmod=tools for managing Linux kernel modules;less=pager program similar to more;libc-bin=GNU C Library: Binaries;libc6=GNU C Library: Shared libraries;libpam-modules=Pluggable Authentication Modules for PAM
libssl1.1=Secure Sockets Layer toolkit - shared libraries;libssl3=Secure Sockets Layer toolkit - shared libraries;login=system login tools;logrotate=Log rotation utility;lsb-base=Linux Standard Base init script functionality;mawk=Pattern scanning and text processing language;mount=tools for mounting and manipulating filesystems;nano=small, friendly text editor inspired by Pico
net-tools=NET-3 networking toolkit;netbase=Basic TCP/IP networking system;openssh-client=secure shell (SSH) client, for secure access to remote machines;openssh-server=secure shell (SSH) server, for secure access from remote machines;openssl=Secure Sockets Layer toolkit - cryptographic utility;passwd=change and administer password and group data;perl=Larry Wall's Practical Extraction and Report Language
procps=/proc file system utilities;python3=interactive high-level object-oriented language (default python3 version);rsyslog=reliable system and kernel logging daemon;sed=GNU stream editor for filtering/transforming text;sudo=Provide limited super user privileges to specific users;systemd=system and service manager;sysvinit-utils=System-V-like utilities;tar=GNU version of the tar archiving utility;tmux=terminal multiplexer
tzdata=time zone and daylight-saving time data;ucf=Update Configuration File(s): preserve user changes to config files;udev=/dev/ and hotplug management daemon;util-linux=miscellaneous system utilities;vim=Vi IMproved - enhanced vi editor;wget=retrieves files from the web;xz-utils=XZ-format compression utilities;zlib1g=compression library - runtime;nginx=small, powerful, scalable web/proxy server
mariadb-server=MariaDB database server (metapackage depending on the latest version);redis-server=Persistent key-value database with network interface;docker-ce=Docker: the open-source application container engine;php7.4-fpm=server-side, HTML-embedded scripting language (FPM-CGI binary);fail2ban=ban hosts that cause multiple authentication errors;vsftpd=lightweight, efficient FTP server written for security;git=fast, scalable, distributed revision control system'''.replace('\n', ';').split(';'))


def waiting(names):
    """The packages that have an update: the welcome text and apt must agree."""
    return [n for n in names if sum(map(ord, n)) % 5 < 3]


def packages(system, extra):
    """Every package with a version that fits the system."""
    known = {'bash': system.bash, 'python3': system.python, 'openssl': system.openssl.split()[1], 'sudo': system.sudo, 'curl': system.curl, 'wget': system.wget,
             'perl': system.perl, 'nano': system.nano, 'vim': system.vim, 'libc6': '%d.%d' % system.glibc, 'glibc': '%d.%d' % system.glibc, 'systemd': system.systemd,
             'openssh-server': system.ssh.split('_')[1].split()[0], 'openssh-client': system.ssh.split('_')[1].split()[0], 'git': system.git}
    end = {'ubuntu20': '-1ubuntu0.%d', 'ubuntu22': '-0ubuntu0.22.04.%d', 'debian11': '-%d+deb11u2', 'slim': '-%d+deb11u2', 'rocky8': '-%d.el8_10'}[system.id]
    out = {}
    for name in BASE[system.family].split():
        name = 'libssl3' if name == 'libssl1.1' and system.id == 'ubuntu22' else name
        n = sum(map(ord, name))
        out[name] = known.get(name, '%d.%d.%d' % (n % 5 + 1, n % 37, n % 7)) + end % (n % 9 + 1)
        if name in REAL and system.family == 'debian':
            out[name] = REAL[name][{'ubuntu20': 0, 'ubuntu22': 1}.get(system.id, 2)]
        elif system.id == 'rocky8':
            out[name] = ROCKY.get(name, system.kernel.rsplit('.', 1)[0])
    out.update(extra)
    return dict(sorted(out.items(), key=lambda x: x[0].lower()))

# Test programs compare the size of well-known programs with the real one. (size, day it was built)
COREUTILS = set('arch base64 basename cat chgrp chmod chown cp cut date dd df dir dirname du echo env expr factor false fold head hostid id install join link ln logname ls md5sum mkdir mkfifo mknod mktemp mv nice nl nohup nproc numfmt od paste '
                'printenv printf pwd readlink realpath rev rm rmdir seq sha1sum sha224sum sha256sum sha384sum sha512sum shred shuf sleep sort split stat stdbuf stty sum sync tac tail tee test timeout touch tr true truncate tsort tty uname uniq unlink users vdir wc who whoami yes'.split())
BUILT = {k: int(calendar.timegm(time.strptime(v, '%Y-%m-%d'))) for k, v in {'ubuntu20': '2019-09-05', 'ubuntu22': '2022-02-07', 'debian11': '2020-09-24', 'slim': '2020-09-24', 'rocky8': '2021-07-09'}.items()}
SIZES = {'ubuntu20': {'ls': 142144, 'cat': 43416, 'cp': 153976, 'mv': 149888, 'date': 108920, 'echo': 39256, 'bash': 1183448, 'dash': 129816, 'sh': 129816, 'chattr': 14656, 'lockr': 14656, 'lsattr': 14656, 'python3': 5490488, 'perl': 3478464},
         'ubuntu22': {'ls': 138208, 'cat': 35280, 'bash': 1396520, 'dash': 125688, 'sh': 125688}, 'debian11': {'ls': 147176, 'cat': 43936, 'bash': 1234376, 'dash': 125560, 'sh': 125560}}
SIZES['slim'] = SIZES['debian11']
