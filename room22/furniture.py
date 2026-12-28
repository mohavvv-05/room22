"""What every Linux has lying around: groups, empty folders, small files.

Nobody writes about these things, but somebody who works with Linux every
day notices when they are missing. One line for each folder. A name with a
slash is a folder, the others are files with a size.
"""
from .library import shelf
from .node import Node

# --- groups: number -> name -------------------------------------------------
GROUPS = {
    'debian': '0root 1daemon 2bin 3sys 4adm 5tty 6disk 7lp 8mail 9news 10uucp 12man 13proxy 15kmem 20dialout 21fax 22voice 24cdrom 25floppy 26tape 27sudo 29audio 30dip 33www-data 34backup 37operator 38list 39irc 40src 41gnats '
              '42shadow 43utmp 44video 45sasl 46plugdev 50staff 60games 100users 65534nogroup 101systemd-journal 102systemd-network 103systemd-resolve 104systemd-timesync 105crontab 106messagebus 107input 108kvm 109render 110syslog '
              '111tss 112uuidd 113tcpdump 114ssh 999systemd-coredump',
    'redhat': '0root 1bin 2daemon 3sys 4adm 5tty 6disk 7lp 8mem 9kmem 10wheel 11cdrom 12mail 15man 18dialout 19floppy 20games 22utmp 33tape 35utempter 36kvm 39video 50ftp 54lock 63audio 65534nobody 100users 999input 998render '
              '190systemd-journal 997systemd-coredump 193systemd-resolve 81dbus 996polkitd 995ssh_keys 993sssd 992chrony 74sshd',
}
# The first group of a user, when it is not the number of the user itself.
FIRST = {
    'debian': {'sync': 65534, 'games': 60, 'man': 12, 'nobody': 65534, '_apt': 65534, 'sshd': 65534, 'systemd-network': 102, 'systemd-resolve': 103, 'systemd-timesync': 104, 'messagebus': 106, 'syslog': 110, 'uuidd': 112,
               'mysql': 115, 'Debian-exim': 117, 'prometheus': 119, 'redis': 121, 'ftp': 122},
    'redhat': {'adm': 4, 'lp': 7, 'sync': 0, 'shutdown': 0, 'halt': 0, 'mail': 12, 'operator': 0, 'games': 100, 'ftp': 50, 'systemd-coredump': 997, 'polkitd': 996, 'sssd': 993, 'chrony': 992},
}


DEVICES = {'0': (136, 0), 'null': (1, 3), 'zero': (1, 5), 'full': (1, 7), 'random': (1, 8), 'urandom': (1, 9), 'kmsg': (1, 11), 'mem': (1, 1), 'port': (1, 4), 'tty': (5, 0), 'console': (5, 1), 'ptmx': (5, 2), 'ttyS0': (4, 64), 'vcs': (7, 0), 'vcs1': (7, 1), 'vcsa': (7, 128),
           'vda': (252, 0), 'vda1': (252, 1), 'vdb': (252, 16), 'vdb1': (252, 17), 'loop0': (7, 0), 'loop1': (7, 1), 'loop-control': (10, 237), 'fuse': (10, 229), 'rtc0': (253, 0), 'ppp': (108, 0), 'nvram': (10, 144), 'psaux': (10, 1), 'hpet': (10, 228)}


def device(path):
    """The two numbers of a device, as "ls -l" shows them."""
    name = path.rsplit('/', 1)[-1]
    return DEVICES.get(name) or ((4, int(name[3:])) if name[3:].isdigit() and name[:3] == 'tty' else (10, sum(map(ord, name)) % 60 + 180))


def groups(system, rows):
    """[(number, name)] of the system, and {user: number of the first group}."""
    known = {}
    for word in GROUPS[system.family].split():
        name = word.lstrip('0123456789')
        known[int(word[:-len(name)])] = name
    first = {n: FIRST[system.family].get(n, uid) for n, uid, *_ in rows}
    for n, uid, *_ in rows:
        known.setdefault(first[n], n)
    return sorted(known.items()), first


# --- folders ------------------------------------------------------------------
BOTH = '''
/run: cryptsetup/ dbus/ lock/ log/ mount/ sudo/ systemd/ tmpfiles.d/ udev/ user/ crond.pid sshd.pid
/run/systemd: ask-password/ generator/ inaccessible/ journal/ machines/ netif/ seats/ sessions/ shutdown/ system/ transient/ units/ users/
/run/user: 0/
/var/cache: ldconfig/ man/ private/
/var/lib: dbus/ logrotate/ misc/ private/ systemd/ sudo/ polkit-1/
/var/lib/systemd: catalog/ coredump/ timers/ random-seed
/var: local/
/etc: alternatives/ bash_completion.d/ binfmt.d/ cron.daily/ cron.hourly/ cron.monthly/ cron.weekly/ dbus-1/ default/ depmod.d/ gss/ iproute2/ kernel/ ld.so.conf.d/ logrotate.d/ modprobe.d/ modules-load.d/ opt/ pam.d/ pm/ polkit-1/ profile.d/ security/ skel/ ssl/ sudoers.d/ sysctl.d/ systemd/ tmpfiles.d/ udev/ vim/ xdg/ bindresvport.blacklist environment ethertypes gai.conf inputrc ld.so.cache libaudit.conf locale.conf login.defs mke2fs.conf nanorc networks protocols rpc securetty services sudoers sysctl.conf
/etc/systemd: network/ system/ user/ journald.conf logind.conf resolved.conf system.conf user.conf
/etc/pam.d: chfn chsh login other passwd runuser runuser-l sshd su su-l sudo systemd-user
/etc/security: limits.d/ namespace.d/ access.conf faillock.conf group.conf limits.conf namespace.conf namespace.init pam_env.conf sepermit.conf time.conf
/etc/ssl: certs/ private/ openssl.cnf
/etc/udev: hwdb.d/ rules.d/ udev.conf
/etc/iproute2: rt_dsfield rt_protos rt_realms rt_scopes rt_tables
/usr/lib: binfmt.d/ environment.d/ firmware/ girepository-1.0/ gnupg/ kernel/ locale/ modprobe.d/ modules/ modules-load.d/ openssh/ polkit-1/ python3/ sudo/ sysctl.d/ sysusers.d/ systemd/ tmpfiles.d/ udev/
/usr/lib/systemd: catalog/ network/ system/ system-generators/ system-preset/ system-shutdown/ system-sleep/ user/ systemd systemd-journald systemd-logind systemd-udevd systemd-shutdown
/usr/share: applications/ awk/ bash-completion/ dbus-1/ dict/ doc/ file/ fonts/ gettext/ glib-2.0/ gnupg/ i18n/ icons/ info/ locale/ man/ mime/ misc/ nano/ perl5/ pixmaps/ pkgconfig/ polkit-1/ python3/ sounds/ tabset/ terminfo/ themes/ vim/ xml/ zoneinfo/ zsh/
/usr/share/zoneinfo: Africa/ America/ Antarctica/ Asia/ Atlantic/ Australia/ Europe/ Etc/ Indian/ Pacific/ UTC GMT iso3166.tab tzdata.zi zone.tab
/usr/share/man: man1/ man2/ man3/ man5/ man7/ man8/ de/ fr/ es/ it/ ja/ pl/ ru/
/usr/local: bin/ etc/ games/ include/ lib/ sbin/ share/ src/
/sys: block/ bus/ class/ dev/ devices/ firmware/ fs/ hypervisor/ kernel/ module/ power/
/sys/class: block/ bdi/ cpuid/ dmi/ gpio/ graphics/ hwmon/ input/ mem/ misc/ net/ pci_bus/ power_supply/ powercap/ rtc/ scsi_disk/ scsi_host/ thermal/ tty/ vc/ virtio-ports/ vtconsole/ watchdog/
/sys/bus: acpi/ cpu/ hid/ i2c/ memory/ pci/ platform/ scsi/ serio/ usb/ virtio/
/sys/fs: bpf/ cgroup/ fuse/ pstore/ selinux/
/sys/kernel: debug/ mm/ security/ slab/ tracing/ notes profiling uevent_seqnum vmcoreinfo
/dev/pts: 0* ptmx*
/dev: block/ bsg/ bus/ char/ cpu/ disk/ dri/ input/ mapper/ net/ hugepages/ mqueue/ shm/ pts/ autofs* btrfs-control* cpu_dma_latency* fuse* hpet* hwrng* kmsg* loop-control* loop0* loop1* mem* nvram* port* ppp* psaux* rtc0* snapshot* tty0* tty1* tty2* tty3* tty4* tty5* tty6* ttyS0* uhid* uinput* vcs* vcs1* vcsa* vga_arbiter* vhost-net* watchdog*
/dev/disk: by-id/ by-partuuid/ by-path/ by-uuid/
'''
DEBIAN = '''
/run: apt-daily/ blkid/ console-setup/ dpkg/ fsck/ motd.d/ network/ screen/ sendsigs.omit.d/ shm/ uuidd/ motd.dynamic
/var/cache: app-info/ apparmor/ apt/ debconf/ fontconfig/ pollinate/
/var/cache/apt: archives/ pkgcache.bin srcpkgcache.bin
/var/cache/apt/archives: partial/ lock
/var/spool: cron/ rsyslog/
/var/lib: AccountsService/ apt/ boltd/ command-not-found/ dhcp/ dpkg/ fwupd/ git/ grub/ initramfs-tools/ landscape/ man-db/ os-prober/ pam/ plymouth/ python3/ tpm/ ubuntu-advantage/ ubuntu-release-upgrader/ ucf/ unattended-upgrades/ update-manager/ update-notifier/ usb_modeswitch/ usbutils/ vim/ xfsdump/
/var/lib/apt: lists/ mirrors/ periodic/ extended_states
/var/lib/dpkg: alternatives/ info/ parts/ triggers/ updates/ arch available diversions lock lock-frontend statoverride status status-old
/var/backups: apt.extended_states.0 dpkg.statoverride.0 dpkg.status.0 dpkg.status.1.gz dpkg.status.2.gz dpkg.diversions.0
/etc: NetworkManager/ X11/ apparmor/ apparmor.d/ apport/ apt/ byobu/ ca-certificates/ calendar/ cloud/ console-setup/ dhcp/ dpkg/ fonts/ fwupd/ groff/ grub.d/ init/ init.d/ initramfs-tools/ insserv.conf.d/ iscsi/ kernel/ ldap/ libnl-3/ lvm/ magic/ mdadm/ multipath/ netplan/ network/ newt/ perl/ python3/ python3.8/ rc0.d/ rc1.d/ rc2.d/ rc3.d/ rc4.d/ rc5.d/ rc6.d/ rcS.d/ rsyslog.d/ screenrc sos/ terminfo/ thermald/ tmpfiles.d/ ubuntu-advantage/ ufw/ update-manager/ update-motd.d/ update-notifier/ vmware-tools/ xattr.conf adduser.conf at.deny bash.bashrc ca-certificates.conf debconf.conf deluser.conf fuse.conf hdparm.conf legal logrotate.conf ltrace.conf magic.mime manpath.config mailcap mime.types modules mtab overlayroot.conf pam.conf popularity-contest.conf rsyslog.conf rmt sensors3.conf subgid subuid ucf.conf updatedb.conf wgetrc zsh_command_not_found
/etc/default: apport console-setup cron cryptdisks dbus grub irqbalance keyboard locale nss rsync ssh ufw useradd
/etc/update-motd.d: 00-header 10-help-text 50-landscape-sysinfo 50-motd-news 85-fwupd 88-esm-announce 90-updates-available 91-release-upgrade 92-unattended-upgrades 95-hwe-eol 97-overlayroot 98-fsck-at-reboot 98-reboot-required
/etc/init.d: apparmor cron dbus grub-common irqbalance kmod procps rsync rsyslog screen-cleanup ssh udev ufw unattended-upgrades uuidd
/etc/apt: apt.conf.d/ auth.conf.d/ preferences.d/ sources.list.d/ trusted.gpg.d/
/etc/apt/apt.conf.d: 01-vendor-ubuntu 01autoremove 10periodic 15update-stamp 20apt-esm-hook.conf 20archive 20auto-upgrades 50command-not-found 50unattended-upgrades 70debconf 99update-notifier
/etc/logrotate.d: alternatives apport apt bootlog btmp dpkg rsyslog ubuntu-advantage-tools ufw unattended-upgrades wtmp
/etc/cron.hourly: .placeholder
/etc/cron.daily: .placeholder apport apt-compat bsdmainutils dpkg logrotate man-db popularity-contest update-notifier-common
/etc/cron.weekly: .placeholder man-db update-notifier-common
/etc/cron.monthly: .placeholder
/etc/profile.d: 01-locale-fix.sh apps-bin-path.sh bash_completion.sh cedilla-portuguese.sh gawk.csh gawk.sh Z97-byobu.sh Z99-cloud-locale-test.sh
/usr/lib: apparmor/ apt/ bfd-plugins/ byobu/ cloud-init/ cnf-update-db command-not-found/ compat-ld/ cryptsetup/ dbus-1.0/ dpkg/ file/ gcc/ git-core/ gold-ld/ grub/ grub-legacy/ init/ initramfs-tools/ language-selector/ locale/ lsb/ man-db/ mime/ os-prober/ packagekit/ pm-utils/ python3.8/ rsyslog/ sasl2/ sftp-server snapd/ sysstat/ tar/ tc/ ubuntu-advantage/ ubuntu-release-upgrader/ update-manager/ update-notifier/ usrmerge/ valgrind/ x86_64-linux-gnu/
/usr/share: adduser/ apport/ base-files/ base-passwd/ binfmts/ bug/ byobu/ ca-certificates/ calendar/ console-setup/ consolefonts/ consoletrans/ debconf/ debhelper/ debianutils/ dpkg/ grub/ initramfs-tools/ keyrings/ landscape/ language-support/ lintian/ menu/ mdadm/ netplan/ os-prober/ pam/ pam-configs/ popularity-contest/ python-apt/ rsyslog/ sensible-utils/ sosreport/ ubuntu-advantage-tools/ ubuntu-release-upgrader/ ucf/ ufw/ unattended-upgrades/ update-notifier/ usb_modeswitch/
'''
REDHAT = '''
/run: auditd.pid chrony/ console/ cockpit/ faillock/ lvm/ motd NetworkManager/ rpcbind/ setrans/ sepermit/ sssd.pid tuned/ initramfs/
/var/cache: dnf/ libX11/ yum/
/var: adm/ crash/ db/ empty/ ftp/ gopher/ kerberos/ nis/ preserve/ yp/
/var/spool: anacron/ at/ cron/ lpd/ postfix/ plymouth/
/var/lib: NetworkManager/ alternatives/ authselect/ chrony/ dhclient/ dnf/ games/ gssproxy/ initramfs/ os-prober/ plymouth/ portables/ rhsm/ rpm/ rpm-state/ rsyslog/ selinux/ setroubleshoot/ sss/ tpm2-tss/ tuned/ unbound/
/etc: NetworkManager/ X11/ audit/ authselect/ chkconfig.d/ cifs-utils/ cockpit/ crypto-policies/ dconf/ dnf/ dracut.conf.d/ exports.d/ firewalld/ fonts/ gcrypt/ groff/ grub.d/ gssproxy/ init.d/ issue.d/ keepalived/ krb5.conf.d/ libibverbs.d/ libnl/ libreport/ libssh/ logrotate.d/ lvm/ man_db.conf microcode_ctl/ motd.d/ oddjob/ openldap/ pkcs11/ pki/ plymouth/ popt.d/ ppp/ prelink.conf.d/ qemu-ga/ rc.d/ rc0.d/ rc1.d/ rc2.d/ rc3.d/ rc4.d/ rc5.d/ rc6.d/ rhsm/ rpm/ rwtab.d/ samba/ sasl2/ selinux/ setroubleshoot/ sos/ sssd/ statetab.d/ subscription-manager/ sysconfig/ terminfo/ trusted-key.key tuned/ unbound/ yum/ yum.repos.d/ DIR_COLORS GREP_COLORS adjtime aliases anacrontab at.deny bashrc chrony.conf chrony.keys csh.cshrc csh.login dracut.conf exports filesystems grub2.cfg idmapd.conf inittab krb5.conf logrotate.conf magic mime.types my.cnf nfs.conf printcap rsyslog.conf screenrc sestatus.conf subgid subuid sudo-ldap.conf sudo.conf system-release-cpe tcsd.conf vconsole.conf vimrc virc wgetrc xattr.conf
/etc/sysconfig: cbq/ console/ modules/ network-scripts/ anaconda atd chronyd cpupower crond firewalld grub irqbalance kdump kernel man-db network nftables.conf rsyslog run-parts samba selinux sshd
/etc/logrotate.d: btmp chrony dnf firewalld httpd psacct rsyslog samba sssd up2date wtmp
/etc/cron.daily: logrotate
/etc/cron.hourly: 0anacron
/etc/profile.d: bash_completion.sh colorgrep.csh colorgrep.sh colorls.csh colorls.sh colorxzgrep.sh colorzgrep.sh csh.local gawk.sh lang.csh lang.sh less.csh less.sh sh.local vim.sh which2.sh
/etc/yum.repos.d: Rocky-AppStream.repo Rocky-Devel.repo Rocky-Extras.repo Rocky-HighAvailability.repo Rocky-Media.repo Rocky-Plus.repo Rocky-PowerTools.repo Rocky-Sources.repo epel.repo epel-testing.repo
/usr/lib: NetworkManager/ alsa/ cpp cups/ debug/ dracut/ firewalld/ fontconfig/ games/ gcc/ grub/ java/ jvm/ kbd/ kdump/ motd/ node_modules/ os.release.d/ pam.d/ polkit-1/ python2.7/ python3.6/ rpm/ sasl2/ sendmail.postfix sse2/ swidtag/ tuned/ yum-plugins/
/usr/share: X11/ alsa/ authselect/ augeas/ backgrounds/ cracklib/ crypto-policies/ desktop-directories/ empty/ games/ gcc-8/ gdb/ gnome/ help/ idl/ licenses/ libreport/ mime-info/ omf/ os-prober/ p11-kit/ pki/ plymouth/ rhel/ rhsm/ rocky-logos/ rocky-release/ selinux/ setroubleshoot/ sos/ systemd/ tuned/ wallpapers/ xsessions/
/usr: libexec/
/usr/libexec: coreutils/ getconf/ git-core/ initscripts/ openssh/ postfix/ selinux/ sudo/ utempter/ platform-python
'''
IN_BOX = ('/etc', '/usr/lib', '/usr/share', '/var', '/usr/local')   # what a small container has too
SECRET = ('sudoers', 'chrony.keys', '.placeholder')


def furnish(w):
    """Put everything in its place. What is already there stays."""
    red, nodes = w.system.family == 'redhat', w.disk.nodes
    ubuntu, books = w.system.name == 'Ubuntu', shelf(w.system) if not w.box else {}
    server = ('NetworkManager', 'mdadm', 'iscsi', 'vmware', 'thermald', 'multipath', 'sos', 'sensors3', 'lvm', 'hdparm', 'pm/', 'fuse', 'initramfs', 'kernel', 'ufw', 'rsyslog', 'screenrc', 'console', 'systemd', 'udev', 'modprobe', 'modules', 'X11', 'vim', 'polkit', 'cryptsetup', 'plymouth', 'grub', 'ubuntu', 'snapd', 'cloud')
    foreign = () if ubuntu else ('ubuntu-', 'landscape', 'snapd', 'pollinate', 'cloud', 'byobu', 'apport', 'legal', 'netplan', 'update-notifier', 'update-manager', '00-header', '50-', '9', '88-', '85-', '01-vendor', '20apt', '15update', 'fwupd', 'overlayroot', 'popularity', 'Z9', 'language-')
    for line in (BOTH + ('' if w.box else REDHAT if red else DEBIAN)).strip().splitlines():
        if not line:
            continue
        folder, names = line.split(': ', 1)
        if w.box and not folder.startswith(IN_BOX):
            continue
        for name in names.split() if not w.box else names.split()[::3]:
            path = folder + '/' + name.rstrip('/*')
            if path in nodes or name.startswith(foreign) and not red or w.box and name.startswith(server) or not ubuntu and not red and name.startswith(server[:7]):
                continue
            path = path.replace('python3.8', 'python' + '.'.join(w.system.python.split('.')[:2]))
            if name[-1] == '/':
                w.folder(path)
            elif name[-1] == '*':
                w.disk.add(path, Node('b' if 'loop0' in name or 'loop1' in name else 'c', '', mode=0 if path == '/dev/pts/ptmx' else 0o620 if 'tty' in path or 'vcs' in name or path == '/dev/pts/0' else 0o660, gid=5 if 'tty' in path or 'vcs' in name or path == '/dev/pts/0' else 6 if 'loop' in name else 0, mtime=w.boot))
            else:
                text = '%d\n' % w.rng.randint(700, 990) if name.endswith('.pid') else books.get(path)
                number = sum(map(ord, path)) * 7 % 5000 + 60
                if text is None and folder.startswith('/etc') and name not in SECRET:
                    text = '# %s - see the manual page for what you can write here\n' % name if number % 2 else '#\n# This file is part of the %s package.\n#\n' % name.split('.')[0].lower()
                w.sized(path, number, mode=0o440 if name in SECRET[:2] else 0o755 if folder.endswith(('.daily', '.weekly', '.hourly', 'init.d', 'motd.d')) and name[0] != '.' else 0o644) if text is None else w.file(path, text, mode=0o755 if folder.endswith(('.daily', '.weekly', '.hourly', 'init.d', 'motd.d')) else 0o644)
    for path in books:
        if path in ('/etc/ssh/sshd_config', '/etc/login.defs', '/etc/sysctl.conf') or path not in nodes and path.startswith('/etc/pam.d/'):
            text = books[path].replace('ChallengeResponse', 'KbdInteractive') if w.system.id == 'ubuntu22' else books[path]
            w.file(path, text, mode=0o600 if red and 'sshd' in path and 'ssh/' in path else 0o644)
    if not w.box:
        people = ''.join('%s:%d:65536\n' % (n, 100000 + 65536 * i) for i, n in enumerate(n for n, (uid, _) in w.users.items() if 1000 <= uid < 60000))
        for path in ('/etc/subuid', '/etc/subgid'):
            w.file(path, people)
        w.link('/etc/mtab', '../proc/self/mounts')
        real, short = ('/var/spool/mail', '/var/mail') if red else ('/var/mail', '/var/spool/mail')
        w.folder(real)
        if short not in nodes:
            w.link(short, 'spool/mail' if red else '../mail')
        for path, mode, gid in (('/run/sudo', 0o711, 0), ('/run/user/0', 0o700, 0), (real, 0o775 if red else 0o2775, 12 if red else 8), ('/var/spool/rsyslog', 0o700, 4), ('/var/cache/ldconfig', 0o700, 0), ('/var/lib/private', 0o700, 0), ('/etc/ssl/private', 0o710, 0),
                                ('/var/local', 0o2775, 50 if not red else 0), ('/etc/sudoers.d', 0o750, 0), ('/run/screen', 0o1777, 43)):
            if path in nodes:
                nodes[path].mode, nodes[path].gid = mode, gid
        for path in nodes:
            if path.endswith(('/.ssh', '/.docker', '/.gnupg')):
                nodes[path].mode = 0o700
        for path in [p for p in nodes if p.startswith(('/run/', '/sys/', '/dev/'))]:
            nodes[path].mtime = int(w.boot) + (sum(map(ord, path)) % 40 if path.startswith('/run/') else 0)
            if nodes[path].kind == 'd':
                nodes[path].size = 0 if path.startswith('/sys/') else 40 + sum(map(ord, path)) % 9 * 20
