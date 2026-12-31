"""What a person reads when they come in, and who else is there."""
import re
import time

from .living import stamp
from .systems import waiting

DEBIAN = ('\nThe programs included with the Debian GNU/Linux system are free software;\nthe exact distribution terms for each program are described in the\nindividual files in /usr/share/doc/*/copyright.\n\n'
          'Debian GNU/Linux comes with ABSOLUTELY NO WARRANTY, to the extent\npermitted by applicable law.\n')


def last_login(sh):
    """The time and address of the login before this one."""
    for path in ('/var/log/wtmp', '/var/log/lastlog'):       # this login is written there
        if sh.layer.raw(path) is not None and not sh.world.box:
            sh.layer.change(path, mtime=int(sh.now()))
    before = [(t, ip) for t, ip, user, _, ok in sh.layer.logins if ok and user == sh.user][:-1]
    w, now = sh.world, sh.now()
    wrong = 0
    for t, ip, user, _, ok in reversed(sh.layer.logins[:-1]):
        if ok:
            break
        wrong += user == sh.user
    t, ip = before[-1] if before else (now - 97000 - 86400 * (len(sh.user) % 5), w.net + '7')
    text = 'Last login: %s from %s\n' % (stamp(t, '%a %b %e %H:%M:%S %Y'), ip)
    if w.system.family == 'redhat' and wrong:
        text = 'There %s %d failed login attempt%s since the last successful login.\n' % ('were' if wrong > 1 else 'was', wrong, 's' if wrong > 1 else '') + text
    return text


def greeting(sh):
    w, s, now = sh.world, sh.world.system, sh.now()
    if w.box:
        return getattr(w, 'banner', '')
    if sh.layer.raw(sh.home + '/.hushlogin') is not None:
        return ''
    if s.family == 'redhat':
        return 'Activate the web console with: systemctl enable --now cockpit.socket\n\n' + last_login(sh)
    if s.name != 'Ubuntu':
        return 'Linux %s %s %s x86_64\n' % (w.host, s.kernel, s.build) + DEBIAN + last_login(sh)
    count = len(waiting(w.packages))
    used = {'files': 41, 'gpu': 57}.get(w.role, 62)
    rows = [('System load:', '%.2f' % sh.load()[0], 'Processes:', str(len(sh.everyone()))),
            ('Usage of /:', '%.1f%% of %.2fGB' % (used, min(w.disk_gb, 80) * .978), 'Users logged in:', str(len(sh.others()))),
            ('Memory usage:', '%d%%' % (38 + len(w.host) % 9), 'IPv4 address for %s:' % s.iface, w.ip), ('Swap usage:', '1%', '', '')]
    info = ''.join('  %-13s %-20s %s' % (a, b, ('%-22s %s' % (c, d)) if c else '') + '\n' for a, b, c, d in rows)
    info = re.sub(r' +\n', '\n', info)
    new = 'New release \'%s LTS\' available.\nRun \'do-release-upgrade\' to upgrade to it.\n\n' % ('22.04.5' if s.id == 'ubuntu20' else '24.04.3')
    return ('Welcome to %s (GNU/Linux %s x86_64)\n\n * Documentation:  https://help.ubuntu.com\n * Management:     https://landscape.canonical.com\n * Support:        https://ubuntu.com/pro\n\n System information as of %s\n\n%s\n\n'
            '%d updates can be applied immediately.\n%d of these updates are standard security updates.\nTo see these additional updates run: apt list --upgradable\n\n%s\n*** System restart required ***\n%s' % (
                s.pretty, s.kernel, stamp(now, '%a %b %e %H:%M:%S UTC %Y' if s.id == 'ubuntu20' else '%a %b %e %I:%M:%S %p UTC %Y'), info, count, count * 3 // 7, new, last_login(sh)))


WORDS = ('is somebody logged in as {user}? please call me before you change anything on {host}',
         'who is on {host} right now? the night backup starts soon, please keep your hands off the disk',
         '{user} on {host}, is that you {friend}? i see you in "w", write me when you are done')


def owner_comes_home(sh):
    """After some minutes an administrator logs in and asks who is there.

    A program does not read it. A person often answers, hides or runs, and
    that is worth knowing."""
    w = sh.world
    who = w.people[1] if w.people[1] in w.users else w.people[0]
    now, uid = time.time(), sh.tick()
    base = dict(cpu=0.0, mem=0.0, stat='Ss', t=now, unit='ssh.service')
    sh.layer.born += [dict(base, user='root', pid=uid, ppid=1, vsz=13900, rss=8940, tty='?', cmd='sshd: %s [priv]' % who),
                      dict(base, user=who, pid=uid + 7, ppid=uid, vsz=13900, rss=5960, tty='?', stat='S', cmd='sshd: %s@pts/1' % who),
                      dict(base, user=who, pid=uid + 8, ppid=uid + 7, vsz=8276, rss=5180, tty='pts/1', stat='Ss+', cmd='-bash')]
    sh.layer.pids += 9
    sh.layer.owner = who, w.net + '7', now, uid
    text = WORDS[w.rng.randrange(len(WORDS))].format(user=sh.user, host=w.host, friend=w.people[0])
    sh.event('owner', who=who, says=text)
    return '\n\x07Broadcast message from %s@%s (pts/1) (%s):\n\n%s\n\n' % (who, w.host, stamp(now, '%a %b %e %H:%M:%S %Y'), text)


def owner_is_here(sh):
    """(name, address, since) while the administrator is logged in, or None."""
    owner = sh.layer.owner
    return owner[:3] if owner and time.time() - owner[2] < 1500 and not {owner[3], owner[3] + 7, owner[3] + 8} & set(sh.layer.dead) else None
