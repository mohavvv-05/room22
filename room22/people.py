"""Users, groups and passwords: passwd, chpasswd, useradd, usermod, chage and friends.

They change the files in /etc on the visitor's own layer. What others see of
it is decided in ring.py (the users) and accounts.py (the passwords): a new
password works from every address, and the old one stops, like on a real server.
"""
import posixpath
import re
import time

from .accounts import hash_like
from .commands import options, program, walk
from .disk import join
from .node import DiskError, Node

DAY = 86400
USAGE = '''Usage: passwd [options] [LOGIN]

Options:
  -a, --all                     report password status on all accounts
  -d, --delete                  delete the password for the named account
  -e, --expire                  force expire the password for the named account
  -h, --help                    display this help message and exit
  -k, --keep-tokens             change password only if expired
  -i, --inactive INACTIVE       set password inactive after expiration
                                to INACTIVE
  -l, --lock                    lock the password of the named account
  -n, --mindays MIN_DAYS        set minimum number of days before password
                                change to MIN_DAYS
  -q, --quiet                   quiet mode
  -r, --repository REPOSITORY   change password in REPOSITORY repository
  -R, --root CHROOT_DIR         directory to chroot into
  -S, --status                  report password status on the named account
  -u, --unlock                  unlock the password of the named account
  -w, --warndays WARN_DAYS      set expiration warning days to WARN_DAYS
  -x, --maxdays MAX_DAYS        set maximum number of days before password
                                change to MAX_DAYS

'''


def rows(sh, path):
    """The lines of /etc/passwd, /etc/shadow or /etc/group, cut at the colons."""
    node = sh.layer.raw(path)
    return [l.split(':') for l in node.text(sh).splitlines()] if node is not None and node.kind == 'f' else []


def save(sh, path, lines):
    sh.layer.write(path, ''.join(':'.join(l) + '\n' for l in lines))


def shadow(sh, user, word=None, day=None):
    """Read the line of a user in /etc/shadow, or change its password field and its day."""
    lines = rows(sh, '/etc/shadow')
    line = next((l for l in lines if l[0] == user and len(l) > 7), None)
    if word is None and day is None:
        return line
    if line is None:
        line = [user, '!', str(int(sh.now() // DAY)), '0', '99999', '7', '', '', '']
        lines.append(line)
    line[1] = line[1] if word is None else word
    line[2] = str(int(sh.now() // DAY) if day is None else day)
    save(sh, '/etc/shadow', lines)


def crypted(sh, user, new):
    ring, role = sh.layer.ring, sh.world.role
    return hash_like(ring.accounts.mark(role, user, new) if ring else '%s:%s' % (sh.world.co.seed, new), user)


def set_password(sh, user, new):
    """A new password. room.py listens to this event and makes it work at the door."""
    sh.event('password', user=user[:40], new=new[:128])
    shadow(sh, user, crypted(sh, user, new))


def set_hash(sh, user, word):
    """They bring the password as a hash: useradd -p, usermod -p, chpasswd -e."""
    sh.event('password', user=user[:40], new=(sh.guest.hashes.get(word, '') if sh.guest else '')[:128], hash=word[:120])
    shadow(sh, user, word)


@program('passwd')
def passwd(sh, args, io):
    flags, names = options(args, 'nxwirR')
    red, said = sh.world.system.family == 'redhat', {'delete': 'd', 'expire': 'e', 'lock': 'l', 'unlock': 'u', 'status': 'S', 'quiet': 'q', 'all': 'a', 'help': 'h', 'stdin': 'stdin'}
    for k in [k for k in flags if len(k) > 1]:
        if k not in said or k == 'stdin' and not red:
            io.err("passwd: unrecognized option '--%s'\n" % k[:40] + USAGE)
            return 2
        flags[said[k]] = flags[k]
    bad = next((k for k in flags if len(k) == 1 and k not in 'aSdehiklnqrRuwx'), None)
    if bad or 'h' in flags:
        (io.err if bad else io.out)(("passwd: invalid option -- '%s'\n" % bad if bad else '') + USAGE)
        return 2 if bad else 0
    user = names[0] if names else sh.user
    everyone = sh.users
    if user not in everyone:
        io.err("passwd: user '%s' does not exist\n" % user[:40] if not red else "passwd: Unknown user name '%s'.\n" % user[:40])
        return 1
    if sh.uid and (user != sh.user or set('dlueaxnwi') & set(flags)):
        io.err('passwd: You may not view or modify password information for %s.\n' % user if user != sh.user else 'passwd: Permission denied.\n')
        return 1
    if 'S' in flags:
        for name in everyone if 'a' in flags else [user]:
            line = shadow(sh, name) or [name, '*', '0', '0', '99999', '7', '', '']
            kind = 'NP' if not line[1] else 'L' if line[1][0] in '!*' else 'P'
            t = time.gmtime(int('0' + re.sub(r'\D', '', line[2])[:6]) * DAY)
            io.out('%s %s %s %s %s %s -1%s\n' % (name, {'P': 'PS', 'L': 'LK'}.get(kind, kind) if red else kind, time.strftime('%F' if red else '%m/%d/%Y', t), line[3] or 0, line[4] or 99999, line[5] or 7,
                                               {'P': ' (Password set, SHA512 crypt.)', 'L': ' (Password locked.)', 'NP': ' (Empty password.)'}[kind] if red else ''))
        return 0
    if set('dluexnwi') & set(flags):
        old = (shadow(sh, user) or [user, '*'])[1]
        if 'l' in flags and old[:1] != '!':
            shadow(sh, user, '!' + old)
            sh.event('lock', user=user[:40])
        elif 'u' in flags and old[:1] == '!':
            if old == '!':
                io.err('passwd: unlocking the password would result in a passwordless account.\nYou should set a password with usermod -p to unlock the password of this account.\n')
                return 3
            shadow(sh, user, old[1:])
            sh.event('lock', user=user[:40], open=True)
        elif 'd' in flags:
            shadow(sh, user, '')
            sh.event('lock', user=user[:40])
        io.out('' if 'q' in flags else 'passwd: password expiry information changed.\n' if not red else 'passwd: Success\n')
        return 0
    if 'stdin' in flags:
        io.out('Changing password for user %s.\n' % user)
        set_password(sh, user, io.stdin.all().split('\n')[0])
        io.out('passwd: all authentication tokens updated successfully.\n')
        return 0
    if sh.live(io) and io.stdin.keys and not any(a[:1] == '-' for a in args[1:]):
        from .apps import passwd as ask
        sh.app = ask(sh, user)
        return 0
    lines = io.stdin.all().splitlines()
    if red:
        io.out('Changing password for user %s.\n' % user)
    elif sh.uid:
        io.out('Changing password for %s.\n' % user)
    if sh.uid:                                               # not root: first the old one
        io.err('Current password: ')
        if not lines or not sh.knows(sh.world.role, user, lines.pop(0)):
            sh.delay += 1.5
            io.err('\npasswd: Authentication token manipulation error\npasswd: password unchanged\n')
            return 10
    io.err('New password: ')
    if not lines:
        io.err('\npasswd: Authentication token manipulation error\npasswd: password unchanged\n' if not red else '\nPassword change aborted.\n')
        return 10
    io.err('Retype new password: ')
    if len(lines) < 2 or lines[0] != lines[1] or not lines[0]:
        io.err('Sorry, passwords do not match.\npasswd: Authentication token manipulation error\npasswd: password unchanged\n' if lines[0] else 'No password supplied\npasswd: Authentication token manipulation error\npasswd: password unchanged\n')
        return 10
    set_password(sh, user, lines[0])
    io.err('passwd: password updated successfully\n' if not red else 'passwd: all authentication tokens updated successfully.\n')
    return 0


@program('chpasswd', at='/usr/sbin')
def chpasswd(sh, args, io):
    if sh.uid:
        io.err('chpasswd: Permission denied.\nchpasswd: cannot lock /etc/passwd; try again later.\n')
        return 1
    flags, code = options(args, 'cRs')[0], 0
    for i, line in enumerate(io.stdin.all().splitlines()[:20], 1):
        user, colon, new = line.partition(':')
        if not colon:
            io.err('chpasswd: line %d: missing new password\n' % i)
            code = 1
        elif user not in sh.users:
            sh.event('password', user=user[:40], new=new[:128], failed=True)
            io.err('chpasswd: (user %s) pam_chauthtok() failed, error:\nAuthentication token manipulation error\nchpasswd: (line %d, user %s) password not changed\n' % (user[:40], i, user[:40]))
            code = 1
        elif 'e' in flags or 'encrypted' in flags:
            set_hash(sh, user, new)
        elif new:
            set_password(sh, user, new)
    return code


@program('chage')
def chage(sh, args, io):
    flags, names = options(args, 'dEIMmWR')
    if not names or names[0] not in sh.users:
        io.err("chage: user '%s' does not exist in /etc/passwd\n" % names[0][:40] if names else 'Usage: chage [options] LOGIN\n')
        return 1 if names else 2
    if sh.uid and ('l' not in flags or names[0] != sh.user):
        io.err('chage: Permission denied.\n')
        return 1
    if 'l' in flags or 'list' in flags:
        line = shadow(sh, names[0]) or [names[0], '*', '0', '0', '99999', '7', '', '']
        day = time.strftime('%b %d, %Y', time.gmtime(int('0' + re.sub(r'\D', '', line[2])[:6]) * DAY))
        for label, value in (('Last password change\t\t\t\t\t', day), ('Password expires\t\t\t\t\t', 'never'), ('Password inactive\t\t\t\t\t', 'never'), ('Account expires\t\t\t\t\t\t', 'never'), ('Minimum number of days between password change\t\t', line[3] or 0),
                             ('Maximum number of days between password change\t\t', line[4] or 99999), ('Number of days of warning before password expires\t', line[5] or 7)):
            io.out('%s: %s\n' % (label, value))


def join_group(sh, user, groups, add=True):
    """Put a user in these groups. Returns the first group that does not exist."""
    lines = rows(sh, '/etc/group')
    for g in groups:
        line = next((l for l in lines if len(l) > 3 and g in (l[0], l[2])), None)
        if line is None:
            return g
        line[3] = ','.join([n for n in line[3].split(',') if n and n != user] + [user] * add)
    save(sh, '/etc/group', lines)
    return None


def make_home(sh, home, uid, gid):
    """A new home with the usual files in it."""
    if sh.layer.raw(home) is not None:
        return
    try:
        sh.layer.put(home, Node('d', '', 0o755 if sh.world.system.id != 'ubuntu22' else 0o750, uid, gid, sh.now()))
        for name in sh.layer.list('/etc/skel'):
            new = sh.layer.raw('/etc/skel/' + name).copy()
            new.uid, new.gid, new.mtime = uid, gid, sh.now()
            sh.layer.put(join(home, name), new)
    except DiskError:
        pass


@program('useradd', 'adduser', at='/usr/sbin')
def useradd(sh, args, io):
    me, red = args[0].rsplit('/', 1)[-1], sh.world.system.family == 'redhat'
    old = me == 'useradd' or red                             # on Red Hat, adduser is another name for useradd
    flags, names = options(args, 'bcdefgGkKpsuZR')
    if sh.uid:
        io.err('%s: Permission denied.\n%s: cannot lock /etc/passwd; try again later.\n' % (me, me) if old else 'adduser: Only root may add a user or group to the system.\n')
        return 1
    if not names or not names[-1]:
        io.err('Usage: useradd [options] LOGIN\n       useradd -D\n       useradd -D [options]\n' if old else 'adduser: Only one or two names allowed.\n')
        return 2
    for k, v in (('home', 'd'), ('home-dir', 'd'), ('shell', 's'), ('uid', 'u'), ('gid', 'g'), ('password', 'p'), ('create-home', 'm'), ('no-create-home', 'M'), ('groups', 'G'), ('non-unique', 'o'), ('comment', 'c'), ('gecos', 'c'), ('ingroup', 'g')):
        if k in flags:                                       # --shell=/bin/bash, or --shell /bin/bash
            i = args.index('--' + k) if '--' + k in args else -1
            flags[v] = flags[k] if flags[k] is not True or v in 'mMo' or i < 0 or i + 2 > len(args) else args[i + 1]
    everyone, name = sh.users, names[-1][:32]
    if not old and len(names) == 2 and names[0] in everyone and name not in everyone:       # adduser bob sudo
        if join_group(sh, names[0], [name]):
            io.err('adduser: The group `%s\' does not exist.\n' % name)
            return 1
        io.out('Adding user `%s\' to group `%s\' ...\nAdding user %s to group %s\nDone.\n' % (names[0], name, names[0], name))
        return 0
    if name in everyone:
        io.err("useradd: user '%s' already exists\n" % name if old else 'adduser: The user `%s\' already exists.\n' % name)
        return 9 if old else 1
    if re.search(r'[:,/\s\x00-\x1f]|^[-+~]', name):
        io.err("useradd: invalid user name '%s'\n" % name if old else 'adduser: To avoid problems, the username should consist only of\nletters, digits, underscores, periods, at signs and dashes, and not start with\na dash (as defined by IEEE Std 1003.1-2001).\n')
        return 3 if old else 1
    taken = {uid for uid, _ in everyone.values()}
    uid = int(str(flags['u'])[:9]) if str(flags.get('u', '')).isdigit() else 1 + max([u for u in taken if 999 < u < 60000], default=999)
    if uid in taken and 'u' in flags and 'o' not in flags:
        io.err('useradd: UID %d is not unique\n' % uid)
        return 4
    gid, lines = uid, rows(sh, '/etc/group')
    if 'g' in flags:
        line = next((l for l in lines if len(l) > 2 and str(flags['g']) in (l[0], l[2])), None)
        if line is None:
            io.err("useradd: group '%s' does not exist\n" % str(flags['g'])[:40])
            return 6
        gid = int('0' + re.sub(r'\D', '', line[2])[:9])
    lost = 'G' in flags and next((g for g in str(flags['G']).split(',') if not any(g in l[:3:2] for l in lines)), None)
    if lost:
        io.err("useradd: group '%s' does not exist\n" % lost[:40])
        return 6
    sh.event('user', name=name)
    home = str(flags.get('d', '/home/' + name))
    shell = str(flags.get('s') or ('/bin/bash' if not old or red else '/bin/sh'))
    note = '' if old else str(flags.get('c', '')) if 'c' in flags else ',,,'
    sh.layer.write('/etc/passwd', '%s:x:%d:%d:%s:%s:%s\n' % (name, uid, gid, note if not old else str(flags.get('c', '')).replace(':', ''), home, shell), True)
    if 'g' not in flags:
        sh.layer.write('/etc/group', '%s:x:%d:\n' % (name, gid), True)
    if 'G' in flags:
        join_group(sh, name, str(flags['G']).split(','))
    if 'm' in flags or (not old or red) and 'M' not in flags:
        make_home(sh, home, uid, gid)
    if isinstance(flags.get('p'), str):
        set_hash(sh, name, flags['p'])
    else:
        shadow(sh, name, '!')
    if not old:
        io.out('' if 'quiet' in flags else 'Adding user `%s\' ...\nAdding new group `%s\' (%d) ...\nAdding new user `%s\' (%d) with group `%s\' ...\nCreating home directory `%s\' ...\nCopying files from `/etc/skel\' ...\n' % (name, name, uid, name, uid, name, home))
        if sh.live(io) and 'disabled-password' not in flags:
            from .apps import passwd as ask
            sh.app = ask(sh, name)
        elif io.stdin.text and 'disabled-password' not in flags:
            passwd(sh, ['passwd', name], io)
    return 0


@program('userdel', 'deluser', at='/usr/sbin')
def userdel(sh, args, io):
    flags, names = options(args, 'RZ')
    old = args[0] == 'userdel'
    if sh.uid or not names:
        io.err('Usage: userdel [options] LOGIN\n' if not sh.uid else '%s: Permission denied.\n%s: cannot lock /etc/passwd; try again later.\n' % (args[0], args[0]) if old else 'deluser: Only root may remove a user or group from the system.\n')
        return 1 if sh.uid else 2
    name = names[0]
    if not old and len(names) == 2:                          # deluser bob sudo
        join_group(sh, name, [names[1]], False)
        io.out('Removing user `%s\' from group `%s\' ...\nDone.\n' % (name, names[1]))
        return 0
    if name not in sh.users:
        io.err("userdel: user '%s' does not exist\n" % name[:40] if old else 'deluser: The user `%s\' does not exist.\n' % name[:40])
        return 6 if old else 2
    uid, home = sh.users[name]
    busy = next((p for p in sh.everyone().values() if p['user'] == name), None)
    if busy and old and 'f' not in flags:
        io.err('userdel: user %s is currently used by process %d\n' % (name, busy['pid']))
        return 8
    sh.event('user', name='-' + name)
    for path in ('/etc/passwd', '/etc/shadow'):
        save(sh, path, [l for l in rows(sh, path) if l[0] != name])
    save(sh, '/etc/group', [l if len(l) < 4 else l[:3] + [','.join(n for n in l[3].split(',') if n and n != name)] for l in rows(sh, '/etc/group') if l[0] != name or len(l) > 3 and l[3].strip(',')])
    if not old:
        io.out('Removing user `%s\' ...\nWarning: group `%s\' has no more members.\nDone.\n' % (name, name))
    if ('r' in flags or 'remove' in flags or 'remove-home' in flags) and home.startswith('/home/') and sh.layer.raw(home) is not None:
        io.err('userdel: %s mail spool (/var/mail/%s) not found\n' % (name, name) if old else '')
        sh.layer.remove(home)
    return 0


@program('usermod', at='/usr/sbin')
def usermod(sh, args, io):
    flags, names = options(args, 'cdefgGlpsuRvVwW')
    if sh.uid or not names:
        io.err('usermod: Permission denied.\nusermod: cannot lock /etc/passwd; try again later.\n' if sh.uid else 'Usage: usermod [options] LOGIN\n')
        return 1 if sh.uid else 2
    user = names[0]
    if user not in sh.users:
        io.err("usermod: user '%s' does not exist\n" % user[:40])
        return 6
    if 'G' in flags or 'groups' in flags:
        groups = str(flags.get('G') or flags['groups']).split(',')
        lines = rows(sh, '/etc/group')
        lost = next((g for g in groups if not any(g in l[:3:2] for l in lines)), None)
        if lost:
            io.err("usermod: group '%s' does not exist\n" % lost[:40])
            return 6
        if not {'a', 'append'} & set(flags):
            save(sh, '/etc/group', [l if len(l) < 4 else l[:3] + [','.join(n for n in l[3].split(',') if n and n != user)] for l in lines])
        join_group(sh, user, groups)
    lines = rows(sh, '/etc/passwd')
    for l in lines:
        if l[0] == user and len(l) > 6:
            l[5], l[6], l[2], l[0] = str(flags.get('d', l[5])), str(flags.get('s', l[6])), str(flags['u']) if str(flags.get('u', '')).isdigit() else l[2], str(flags.get('l', l[0])).replace(':', '')
    if {'d', 's', 'u', 'l'} & set(flags):
        save(sh, '/etc/passwd', lines)
    if isinstance(flags.get('p'), str):
        set_hash(sh, user, flags['p'])
    if 'L' in flags or 'U' in flags:
        return passwd(sh, ['passwd', '-l' if 'L' in flags else '-u', '-q', user], io)
    return 0


@program('groupadd', 'groupdel', 'gpasswd', 'addgroup', 'delgroup', at='/usr/sbin')
def groupadd(sh, args, io):
    flags, names = options(args, 'gadKpR')
    if sh.uid:
        io.err('%s: Permission denied.\n%s: cannot lock /etc/group; try again later.\n' % (args[0], args[0]))
        return 1
    if args[0] == 'gpasswd' and ('a' in flags or 'd' in flags) and names:
        user = str(flags.get('a') or flags.get('d'))
        if user not in sh.users:
            io.err("gpasswd: user '%s' does not exist\n" % user[:40])
            return 3
        if join_group(sh, user, [names[0]], 'a' in flags):
            io.err("gpasswd: group '%s' does not exist in /etc/group\n" % names[0][:40])
            return 3
        io.out('%s user %s %s group %s\n' % (('Adding', user, 'to', names[0]) if 'a' in flags else ('Removing', user, 'from', names[0])))
        return 0
    if not names:
        return 2
    lines, name = rows(sh, '/etc/group'), re.sub(r'[:\s]', '', names[0])[:32]
    there = any(l[0] == name for l in lines)
    if 'del' in args[0]:
        if not there:
            io.err("groupdel: group '%s' does not exist\n" % name)
            return 6
        save(sh, '/etc/group', [l for l in lines if l[0] != name])
    else:
        if there and 'f' not in flags:
            io.err("groupadd: group '%s' already exists\n" % name if args[0] != 'addgroup' else 'addgroup: The group `%s\' already exists.\n' % name)
            return 9
        gid = str(flags.get('g')) if str(flags.get('g', '')).isdigit() else str(1 + max([int(l[2]) for l in lines if len(l) > 2 and l[2].isdigit() and 999 < int(l[2]) < 60000], default=999))
        if not there:
            sh.layer.write('/etc/group', '%s:x:%s:\n' % (name, gid), True)
        io.out('Adding group `%s\' (GID %s) ...\nDone.\n' % (name, gid) if args[0] == 'addgroup' else '')
    return 0


# ===================== files nobody may change: chattr ======================

@program('chattr', 'lockr')
def chattr(sh, args, io):
    """"lockr" is chattr under another name: attackers rename it, so that others
    cannot unlock their files. One of them was here before, so it is there."""
    me, words, change, deep = args[0].rsplit('/', 1)[-1], [], [], False
    for a in args[1:]:
        if re.fullmatch(r'[-+=][aAcCdDeijPsStTuF]+', a) and not words:
            change.append(a)
        elif a in ('-R', '-V', '-f', '-RV', '-VR', '-Rf', '-fR') and not words:
            deep |= 'R' in a
        elif a in ('-p', '-v') and not words:
            continue
        else:
            words.append(a)
    if not change or not words:
        io.err(('Must use \'-v\', =, - or +\n' if words else '') + 'Usage: %s [-pRVf] [-+=aAcCdDeijPsStTuF] [-v version] files...\n' % me if not change or not words else '')
        return 1
    code, locks = 0, sh.layer.locks
    lock = any(c[0] in '+=' and ('i' in c or 'a' in c) for c in change)
    sh.event('hide' if lock else 'file', **({'how': ' '.join(args)[:120]} if lock else {'op': 'chattr', 'path': ' '.join(args[1:])[:200]}))
    for name in words[:50]:
        path = sh.path(name, False)
        node = sh.layer.raw(path) if sh.reach(path) else None
        if node is None:
            io.err('%s: No such file or directory while trying to stat %s\n' % (me, name))
            code = 1
            continue
        if path.startswith(('/proc/', '/sys/', '/dev/', '/run/')) or node.kind not in 'fd':
            io.err('%s: %s while reading flags on %s\n' % (me, 'Operation not supported' if node.kind not in 'fd' else 'Inappropriate ioctl for device', name))
            code = 1
            continue
        for p in list(walk(sh, path))[:200] if deep else [path]:
            if sh.uid and (lock or locks.get(p)):
                io.err('%s: Operation not permitted while setting flags on %s\n' % (me, p if deep else name))
                code = 1
                continue
            now = set(locks.get(p, ''))
            for c in change:
                now = now | set(c[1:]) if c[0] == '+' else now - set(c[1:]) if c[0] == '-' else set(c[1:])
            now &= set('iaAdsuSDcjtTC')
            if now and len(locks) < 200:
                locks[p] = ''.join(now)
            else:
                locks.pop(p, None)
    return code


@program('lsattr')
def lsattr(sh, args, io):
    flags, names = options(args, 'pv')
    code, signs = 0, 'suSDiadAcEjItTeVCFNP' + '--' * (sh.world.system.id in ('ubuntu22', 'debian11'))

    for name in names or ['.']:
        path = sh.path(name)
        n = sh.layer.raw(path) if sh.reach(path) else None
        if n is None:
            io.err('lsattr: No such file or directory while trying to stat %s\n' % name)
            code = 1
            continue
        inside = n.kind == 'd' and 'd' not in flags
        for f, p in [(posixpath.join(name, x), join(path, x)) for x in sh.layer.list(path) if x[0] != '.' or 'a' in flags] if inside else [(name, path)]:
            if (sh.layer.raw(p) or n).kind == 'l':
                continue
            has = sh.layer.locks.get(p, '')
            io.out('%s %s\n' % (''.join(c if c in has or c == 'e' and sh.world.system.family == 'debian' else '-' for c in signs), f))
    return code
