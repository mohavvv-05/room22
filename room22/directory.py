"""The company server: its user directory (LDAP), its shares (Samba), anacron.

The history of its administrator uses these programs, so they must be there.
Everybody may read names in the directory, like on many real servers. The
password from /etc/sssd/sssd.conf opens it too, and we see who used it.
"""
import hashlib
import re
import time

from .commands import options, program
from .company import DOMAIN
from .node import DiskError

BASE = 'dc=borealine,dc=internal'
READER = 'cn=reader,' + BASE
SURNAMES = ('Lang', 'Berg', 'Rask', 'Holm', 'Costa', 'Novak', 'Vries', 'Lind', 'Moser', 'Kask', 'Duarte', 'Falk')
WORK = (('it', 'System administrator'), ('it', 'IT support'), ('finance', 'Accountant'), ('hr', 'HR manager'), ('finance', 'Head of finance'))


def entries(co):
    """[(dn, [(name, value), ...])], in the order of a real server."""
    top = [(BASE, [('objectClass', 'top'), ('objectClass', 'domain'), ('dc', 'borealine'), ('description', BASE)])]
    top += [('ou=%s,%s' % (n, BASE), [('objectClass', 'top'), ('objectClass', 'organizationalUnit'), ('ou', n)]) for n in ('groups', 'people')]
    people, teams = [], {}
    for i, who in enumerate(co.people):
        team, title = WORK[i % len(WORK)]
        teams.setdefault(team, []).append(who)
        last = SURNAMES[hashlib.md5((co.seed + who).encode('utf-8', 'replace'), usedforsecurity=False).digest()[0] % len(SURNAMES)]
        people.append(('uid=%s,ou=people,%s' % (who, BASE), [('objectClass', c) for c in ('top', 'person', 'organizationalPerson', 'inetOrgPerson', 'posixAccount')] + [
            ('uid', who), ('cn', '%s %s' % (who.title(), last)), ('sn', last), ('givenName', who.title()), ('mail', '%s@%s' % (who, DOMAIN)), ('title', title), ('departmentNumber', team),
            ('uidNumber', str(5001 + i)), ('gidNumber', str(6000 + ('finance', 'hr', 'it').index(team))), ('homeDirectory', '/home/' + who), ('loginShell', '/bin/bash')]))
    groups = [('cn=%s,ou=groups,%s' % (t if t != 'it' else 'wheel', BASE), [('objectClass', 'top'), ('objectClass', 'posixGroup'), ('cn', t if t != 'it' else 'wheel'), ('gidNumber', str(6000 + i))] + [('memberUid', w) for w in teams.get(t, [])])
              for i, t in enumerate(('finance', 'hr', 'it'))]
    return top + groups + people + [(READER, [('objectClass', 'top'), ('objectClass', 'applicationProcess'), ('objectClass', 'simpleSecurityObject'), ('cn', 'reader'), ('description', 'sssd and the intranet read with this')])]


def fits(text, values):
    """Does an entry fit a filter like (&(objectClass=person)(uid=p*))? None: the filter is broken."""
    at, deep = 0, 0

    def one():
        nonlocal at, deep
        deep += 1
        if deep > 60 or text[at:at + 1] != '(':
            raise ValueError
        at += 1
        sign = text[at:at + 1]
        if sign and sign in '&|!':
            at += 1
            found = []
            while text[at:at + 1] == '(':
                found.append(one())
            good = all(found) if sign == '&' else any(found) if sign == '|' else not any(found)
        else:
            m = re.compile(r'\s*([\w;.-]+)\s*([~<>]?=)([^()]*)').match(text, at)
            if not m:
                raise ValueError
            at = m.end()
            want = re.compile('.*'.join(map(re.escape, re.sub(r'\*+', '*', m[3]).split('*', 8))), re.I)
            good = any(k.lower() == m[1].lower() and want.fullmatch(v) for k, v in values)
        if text[at:at + 1] != ')':
            raise ValueError
        at += 1
        return good
    try:
        good = one()
        return good if at == len(text) else None
    except ValueError:
        return None


def spoken(dn):
    """uid=petra,ou=people,dc=borealine,dc=internal -> petra, people, borealine.internal"""
    parts = [p.split('=', 1) for p in dn.split(',')]
    return ', '.join([v for k, v in parts if k != 'dc'] + ['.'.join(v for k, v in parts if k == 'dc')])


def running(sh, unit):
    from .system import state
    s = sh.world.services.get(unit)
    return bool(s and state(sh, s)[0])


@program('ldapsearch', on='corp')
def ldapsearch(sh, args, io):
    short = sum(a in ('-L', '-LL', '-LLL') and len(a) - 1 for a in args[1:])
    flags, rest = options([a for a in args if a not in ('-L', '-LL', '-LLL')], 'bDwyHhpszlofPeEYUR')
    [flags.get(x) for x in ('x', 'b', 's', 'z', 'p', 'v', 'Z', 'n', 'o', 'l', 'P', 'e', 'E', 'N', 'M', 'c', 'u', 'A', 't')]
    if 'V' in flags:
        io.err('ldapsearch: @(#) $OpenLDAP: ldapsearch 2.4.46 $\n\t(LDAP library: OpenLDAP 20446)\n')
        return 0
    host = str(flags.get('h') or re.sub(r'^ldap[si]?://|[:/].*$', '', re.sub(r'^(ldap[si]?://)', '', str(flags.get('H', '')))) or 'localhost')
    who, word = str(flags.get('D', '')), flags.get('w')
    if 'y' in flags:
        node = sh.layer.raw(sh.path(str(flags['y'])))
        if node is None:
            io.err('%s: No such file or directory\n' % flags['y'])
            return 1
        word = node.text(sh)
    if 'W' in flags and sh.live(io):
        from .apps import Ask

        def ask():
            given = yield Ask('Enter LDAP Password: ', True)
            out = []
            code = search(sh, flags, rest, short, host, who, given or '', out.append, out.append)
            yield ''.join(out)
            return code
        sh.app = ask()
        return 0
    return search(sh, flags, rest, short, host, who, word, io.out, io.err)


def search(sh, flags, rest, short, host, who, word, out, err):
    co = sh.world.co
    if host not in ('localhost', '127.0.0.1', sh.world.host, sh.world.ip) or not running(sh, 'dirsrv@borealine.service'):
        if co.role_of(host) is None and host not in ('localhost', '127.0.0.1'):
            sh.event('outward', tool='ldapsearch', target=host[:200])
            sh.delay += 3
        err("ldap_sasl_bind(SIMPLE): Can't contact LDAP server (-1)\n")
        return 255
    if 'x' not in flags:
        err('ldap_sasl_interactive_bind_s: Unknown authentication method (-6)\n\tadditional info: SASL(-4): no mechanism available: No worthy mechs found\n')
        return 254
    if who:
        shown = co.came_from(word or '')
        good = who.lower().replace(' ', '') == READER and bool(word) and (word == co.secret('ldap', sh.ip) or bool(shown and shown[0] == 'ldap'))
        sh.event('inside-login', to='LDAP', user=who[:120], password=(word or '')[:128], ok=good)
        if not good:
            err('ldap_bind: Invalid credentials (49)\n' if word else 'ldap_bind: Server is unwilling to perform (53)\n\tadditional info: Unauthenticated binds are not allowed\n')
            return 49 if word else 53
    base, scope = str(flags.get('b', BASE)), {'base': 'baseObject', 'one': 'oneLevel', 'sub': 'subtree'}.get(str(flags.get('s', 'sub')))
    if not scope:
        err('invalid scope: %s\n' % str(flags['s'])[:40])
        return 1
    want = rest.pop(0) if rest and '=' in rest[0] else '(objectclass=*)'
    if not short:
        out('# extended LDIF\n#\n# LDAPv3\n# base <%s>%s with scope %s\n# filter: %s\n# requesting: %s\n#\n\n' % (base, ' (default)' if 'b' not in flags else '', scope, want, ''.join(x + ' ' for x in rest) or 'ALL'))
    elif short == 1:
        out('version: 1\n\n')
    root, found, every = base.lower().replace(' ', ''), [], entries(co)
    known = {dn for dn, _ in every}
    for dn, values in every:
        level = dn[:-len(root) - 1].count(',') + 1 if dn != root and dn.endswith(',' + root) else 0 if dn == root else -1
        ok = fits(want if want[:1] == '(' else '(%s)' % want, values)
        if ok is None:
            err('ldap_search_ext: Bad search filter (-7)\n')
            return 249
        if ok and (level == 0 and scope != 'oneLevel' or level == 1 and scope != 'baseObject' or level > 1 and scope == 'subtree'):
            found.append((dn, values))
    most = int(flags['z']) if str(flags.get('z', '')).isdigit() and int(flags['z']) else 2000
    names = [x.lower() for x in rest if x not in ('*', '+')]
    for dn, values in found[:most] if root in known else ():
        out(('# %s\n' % spoken(dn) if short < 2 else '') + 'dn: %s\n' % dn + ''.join('%s: %s\n' % x for x in values if not names or x[0].lower() in names) + '\n')
    code, say = (32, 'No such object') if root not in known else (4, 'Size limit exceeded') if len(found) > most else (0, 'Success')
    if short < 2:
        out('# search result\nsearch: 2\nresult: %d %s\n' % (code, say) + ('matchedDN: %s\n' % BASE if code == 32 and root.endswith(BASE) else '') + '\n# numResponses: %d\n' % (min(len(found), most) + 1) + ('# numEntries: %d\n' % min(len(found), most) if found else ''))
    elif code:
        out('%s (%d)\n' % (say, code) + ('Matched DN: %s\n' % BASE if code == 32 and root.endswith(BASE) else ''))
    return code


# --- Samba ---------------------------------------------------------------
@program('testparm', on='corp')
def testparm(sh, args, io):
    flags, rest = options(args)
    path, quiet = rest[0] if rest else '/etc/samba/smb.conf', 's' in flags or 'suppress-prompt' in flags
    if 'V' in flags or 'version' in flags:
        io.out('Version 4.19.4\n')
        return 0
    io.err('Load smb config files from %s\n' % path)
    try:
        node = sh.layer.get(path, sh.cwd)
    except DiskError:
        node = None
    if node is None or node.kind != 'f':
        io.err('Error loading services.\n')
        return 1
    parts, name = {'global': {}}, 'global'
    for line in sh.opened(sh.path(path), node).split('\n')[:2000]:
        line = line.strip()
        if m := re.fullmatch(r'\[([^\]]+)\]', line):
            name = m[1] if m[1].lower() != 'global' else 'global'
            parts.setdefault(name, {})
        elif '=' in line and line[0] not in '#;':
            k, _, v = line.partition('=')
            k, v = ' '.join(k.lower().split()), v.strip()
            k, v = ('read only', 'No' if v.lower() in ('yes', 'true', '1') else 'Yes') if k in ('writable', 'writeable', 'write ok') else (k, v)
            parts[name][k] = {'yes': 'Yes', 'true': 'Yes', 'no': 'No', 'false': 'No'}.get(v.lower(), v.upper() if k == 'security' else v)
    io.err('Loaded services file OK.\nWeak crypto is allowed by GnuTLS (e.g. NTLM as a compatibility fallback)\n\nServer role: ROLE_STANDALONE\n\n')
    rows = ['# Global parameters\n']
    for i, (name, values) in enumerate(parts.items()):
        usual = {'read only': 'Yes', 'browseable': 'Yes', 'guest ok': 'No', 'available': 'Yes'}
        rows.append(('\n\n' if i else '') + '[%s]\n' % name + ''.join('\t%s = %s\n' % (k, values[k]) for k in sorted(values) if usual.get(k) != values[k]) + ('' if i else '\tidmap config * : backend = tdb\n'))
    if quiet or not sh.live(io):
        io.out(''.join(rows))
        return 0
    from .apps import Ask

    def wait():
        yield Ask('Press enter to see a dump of your service definitions\n')
        yield '\n' + ''.join(rows)
        return 0
    sh.app = wait()
    return 0


@program('smbstatus', on='corp')
def smbstatus(sh, args, io):
    flags, _ = options(args, 'unds')
    if 'V' in flags or 'version' in flags:
        io.out('Version 4.19.4\n')
        return 0
    if sh.uid:
        io.err('smbstatus only works as root!\n')
        return 1
    only = [x for x in 'pSLb' if x in flags] or [x for x, long in (('p', 'processes'), ('S', 'shares'), ('L', 'locks'), ('b', 'brief')) if long in flags]
    if not only or set(only) & {'p', 'b'}:
        head = '%-7s %-12s %-12s %-41s %-17s %-20s %-21s\n' % ('PID', 'Username', 'Group', 'Machine', 'Protocol Version', 'Encryption', 'Signing')
        io.out('\nSamba version 4.19.4\n' + head + '-' * (len(head) - 1) + '\n')
    if not only or 'S' in only:
        head = '%-12s %-7s %-13s %-32s %-12s %-12s\n' % ('Service', 'pid', 'Machine', 'Connected at', 'Encryption', 'Signing')
        io.out('\n' + head + '-' * (len(head) - 1) + '\n\n')
    if not only or 'L' in only:                              # nobody works at this hour, so "ss" shows no connection either
        io.out('No locked files\n\n')
    return 0


@program('anacron', at='/usr/sbin', on='redhat')
def anacron(sh, args, io):
    flags, _ = options(args, 'tS')
    [flags.get(x) for x in 'sfuqn']
    if 'V' in flags:
        io.out('Anacron from project cronie 1.5.2\nCopyright (C) 1998  Itai Tzur <itzur@actcom.co.il>\n')
    elif 'd' in flags:
        io.err('Anacron started on %s\nNormal exit (0 jobs run)\n' % time.strftime('%F', time.gmtime(sh.now())))
    return 0
