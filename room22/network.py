"""The network, seen from inside the fake company.

Nothing here opens a connection. An address on the internet is written in
the log and gets a believable answer. The machines of the company can
be reached: "ssh db-01" really brings the visitor to the fake database.
"""
import hashlib
import posixpath
import re
import time

from .commands import human, inputs, number, options, program, table
from .company import DOMAIN, KEYS
from .living import traffic
from .node import DiskError, Node
from .shell import Shell
from . import system
from .world import elf

SCRIPT = re.compile(r'\.(sh|txt|pl|py|php|html?|json|conf|ya?ml)$')
WHERE = re.compile(r'(^|\.)(ifconfig\.(me|co|io)|icanhazip\.com|ipinfo\.io|api\.ipify\.org|ip\.sb|ipecho\.net|checkip\.amazonaws\.com|myip\.\w+|whatismyip\.\w+|ident\.me|ip-api\.com|httpbin\.org)$')


def fake_file(url, text=False):
    """What a program gets for its address. We do not know what is really there."""
    name = url.split('?')[0].rstrip('/').rsplit('/', 1)[-1]
    if text or SCRIPT.search(name) or '.' not in name and '/' not in url.split('://')[-1]:
        many = int(hashlib.md5(url.encode('utf-8', 'replace'), usedforsecurity=False).hexdigest()[:4], 16)
        return Node('f', '#!/bin/bash\n', size=600 + many % 5000)
    return Node('f', elf(url), size=40000 + int(hashlib.md5(url.encode('utf-8', 'replace'), usedforsecurity=False).hexdigest()[:5], 16), tag='elf')


def host_of(url):
    return url.split('://')[-1].split('/')[0].split('@')[-1]


def name_of(url):
    tail = url.split('://')[-1].split('?')[0]
    return tail.rsplit('/', 1)[-1] if '/' in tail else ''


def to_shell(sh, io):
    """Does the next command of this pipe run what we print? (wget -O- ... | sh)"""
    if io.o is sh.normal or not hasattr(io.o, 'text'):
        return False
    after = [t for t, _ in sh.pipe_texts[sh.at + 1:]] if sh.pipe_texts else []
    return not after or bool(re.match(r'(?:sudo |nohup |/\S*/|env )*(?:ba|da|z|k)?sh\b|python|perl|php|crontab', after[0] or 'sh'))


PUBLIC = {'1.1.1.1', '1.0.0.1', '8.8.8.8', '8.8.4.4', '9.9.9.9', '208.67.222.222', '208.67.220.220'}       # everybody knows these, and that they have no files
MOVED = '<html>\r\n<head><title>301 Moved Permanently</title></head>\r\n<body>\r\n<center><h1>301 Moved Permanently</h1></center>\r\n<hr><center>cloudflare</center>\r\n</body>\r\n</html>\r\n'


def ask_web(sh, url, tool, io=None):
    """(status, headers, Node) for a web address. Nothing is sent."""
    full = url if '://' in url else 'http://' + url
    host = host_of(full).rsplit(':', 1)[0]
    if host in ('localhost', '127.0.0.1', sh.world.host, sh.world.ip) or sh.world.co.role_of(host):
        role = sh.world.role if host in ('localhost', '127.0.0.1') else sh.world.co.role_of(host)
        return inside(sh, role, full)
    sh.event('url', url=full[:500], tool=tool, name=name_of(full)[:120])
    sh.delay += 0.5 + len(url) % 9 / 10
    if WHERE.search(host):
        co = sh.world.co
        if co.public:
            body = co.public + '\n'
            if 'ipinfo' in host or 'ip-api' in host or '/json' in full:
                body = '{\n  "ip": "%s",\n  "org": "%s"\n}' % (co.public, co.owner or 'AS64500 Example Hosting')
                body = (co.owner or 'AS64500 Example Hosting') + '\n' if full.endswith('/org') else body
            return 200, 'text/plain', Node('f', body)
        sh.delay += 4                            # the owner did not tell us our address: say nothing wrong
        raise DiskError('Failed to connect to %s port %s: Connection timed out' % (host, 443 if full[:5] == 'https' else 80))
    if host in PUBLIC:
        if host[:2] == '1.' and full[:3] != 'ftp' and full[:4] != 'tftp':
            return (404, 'cloudflare', Node('f', NGINX404.replace('nginx/1.18.0 (Ubuntu)', 'cloudflare'))) if tool in ('wget', 'busybox wget') else (301, 'cloudflare', Node('f', MOVED))
        sh.delay += 4
        raise DiskError('Failed to connect to %s port %s: Connection timed out' % (host, 443 if full[:5] == 'https' else 80))
    if sh.guest and sh.guest.person and sh.world.role == 'router':
        sh.delay += 4                            # no proxy out here: it just takes too long
        raise DiskError('Failed to connect to %s port %s: Connection timed out' % (host, 443 if full[:5] == 'https' else 80))
    if sh.guest and sh.guest.person:             # people meet the company's proxy, programs get their file
        return 403, 'squid', Node('f', SQUID % (full[:200], full[:200]))
    return 200, 'application/octet-stream', fake_file(full, bool(io) and to_shell(sh, io))


SQUID = '''<!DOCTYPE html PUBLIC "-//W3C//DTD HTML 4.01//EN" "http://www.w3.org/TR/html4/strict.dtd">
<html><head>
<title>ERROR: The requested URL could not be retrieved</title>
</head><body id=ERR_ACCESS_DENIED>
<h1>ERROR</h1><h2>The requested URL could not be retrieved</h2><hr>
<p>The following error was encountered while trying to retrieve the URL: <a href="%s">%s</a></p>
<blockquote><p><b>Access Denied.</b></p></blockquote>
<p>Access control configuration prevents your request from being allowed at this time. Please contact your service provider if you feel this is incorrect.</p>
<p>Your cache administrator is <a href="mailto:it@borealine.internal">it@borealine.internal</a>.</p>
</body></html>
'''


def inside(sh, role, url):
    """The websites of the fake company."""
    co, path = sh.world.co, '/' + url.split('://')[-1].partition('/')[2].split('?')[0]
    port = (re.search(r':(\d+)$', host_of(url)) or [0, '443' if url.startswith('https') else '80'])[1]
    w = co.machine(role)
    if not any(kind == 'tcp' and p == int(port) and (a[:3] != '127' or role == sh.world.role) for kind, a, p, _, _ in w.ports):
        raise DiskError('Failed to connect to %s port %s: Connection refused' % (host_of(url).split(':')[0], port))
    if role == 'web' and 'portal' in url:
        return (200, 'nginx', Node('f', LOGIN)) if path in ('/', '/login') else (404, 'nginx', Node('f', NGINX404))
    if role == 'web':
        return 200, 'nginx', Node('f', '<!doctype html>\n<html lang="en-US">\n<head>\n<meta name="generator" content="WordPress 6.4.3" />\n<title>Borealine Freight &#8211; Moving the north</title>\n</head>\n<body class="home wp-theme-borealine">\n<h1>Borealine Freight</h1>\n<p>Road, rail and harbour. Since 1994.</p>\n</body>\n</html>\n')
    if role == 'build' and port in ('5000', '8080', '3000'):
        return 200, '', Node('f', {'5000': '{"repositories":["freight-api","tracker"]}\n' if '_catalog' in path else '{}\n', '8080': '{"service":"freight-api","version":"2.14.1","status":"ok"}\n', '3000': '<a href="/login">Found</a>.\n'}[port])
    folder = {'files': '/var/www/html', 'corp': '/var/www/intranet'}.get(role)
    node = w.disk.nodes.get(folder + ('/index.html' if path == '/' else path)) if folder else None
    return (200, 'nginx' if role == 'files' else 'Apache', Node('f', node.text())) if node is not None and node.kind == 'f' else (404, 'nginx', Node('f', NGINX404))


NGINX404 = '<html>\r\n<head><title>404 Not Found</title></head>\r\n<body>\r\n<center><h1>404 Not Found</h1></center>\r\n<hr><center>nginx/1.18.0 (Ubuntu)</center>\r\n</body>\r\n</html>\r\n'
LOGIN = '''<!DOCTYPE html>
<html lang="en">
<head><meta charset="utf-8"><title>Customs portal</title></head>
<body>
<form method="POST" action="/login">
<input type="hidden" name="_token" value="Yw3kq0Zr7cVhT1mJx8Ne5bUoPzAqLs2D">
<label>E-mail <input name="email" type="email"></label>
<label>Password <input name="password" type="password"></label>
<button>Log in</button>
</form>
</body>
</html>
'''


@program('wget')
def wget(sh, args, io):
    flags, rest = options(args, 'OPTtoUi')
    if not rest:
        io.err('wget: missing URL\nUsage: wget [OPTION]... [URL]...\n\nTry `wget --help\' for more options.\n')
        return 1
    code = 0
    for url in rest[:5]:
        full = url if '://' in url else 'http://' + url
        began = sh.now()
        try:
            status, server, node = ask_web(sh, url, 'wget', io if str(flags.get('O', '')) == '-' else None)
        except DiskError as e:
            io.err('--%s--  %s\nConnecting to %s... failed: Connection %s.\n' % (time.strftime('%F %T', time.gmtime(began)), full, host_of(full), 'timed out' if 'timed out' in str(e) else 'refused'))
            return 4
        name = name_of(full) or 'index.html'
        out = str(flags.get('O', '')) or posixpath.join(str(flags.get('P', '')), name)
        size, quiet = node.length(), 'q' in flags
        internal = sh.world.co.role_of(host_of(full).split(':')[0])
        via = '%s%s... connected.\n%s request sent' % (sh.world.co.net, '2:3128', 'Proxy') if status == 403 else '%s... connected.\nHTTP request sent' % (host_of(full) if ':' in host_of(full) else '%s:%s' % (host_of(full), 443 if full[:5] == 'https' else 80))
        if not quiet:
            io.err('--%s--  %s\nConnecting to %s, awaiting response... ' % (time.strftime('%F %T', time.gmtime(began)), full, via))
        if status != 200:
            io.err('' if quiet else '%d %s\n%s ERROR %d: %s.\n\n' % (status, {403: 'Forbidden', 404: 'Not Found'}[status], time.strftime('%F %T', time.gmtime(sh.now())), status, {403: 'Forbidden', 404: 'Not Found'}[status]))
            code = 8
            continue
        if not quiet:
            io.err('200 OK\nLength: %d%s [%s]\nSaving to: ‘%s’\n\n' % (size, ' (%s)' % human(size) if size > 1023 else '', 'text/html' if internal else 'application/octet-stream', out))
            sh.delay += .2
            if sh.live(io):
                io.err('%-19s 100%%[===================>] %7s  --.-KB/s    in 0.03s   \n\n' % (out[-19:], human(size)))
            io.err('%s (%.2f MB/s) - ‘%s’ saved [%d/%d]\n\n' % (time.strftime('%F %T', time.gmtime(sh.now())), 1.31 + size % 90 / 30, out, size, size))
        if out == '-':
            io.out(node.text())
        else:
            node.mtime, node.uid = sh.now(), sh.uid
            sh.layer.put(sh.path(out), node)
    return code


def busybox_wget(sh, args, io):
    """BusyBox has its own small wget, and Telnet attackers use only that one."""
    flags, rest = options(args, 'OTPUYot')
    if not rest:
        io.err(sh.world.busybox + '\n\nUsage: wget [-c|--continue] [--spider] [-q|--quiet] [-O|--output-document FILE]\n\t[--header \'header: value\'] [-Y|--proxy on/off] [-P DIR]\n\t[-S|--server-response] [-U|--user-agent AGENT] [-T SEC] URL...\n\nRetrieve files via HTTP or FTP\n')
        return 1
    quiet, out = 'q' in flags or 'quiet' in flags, str(flags.get('O') or flags.get('output-document') or '')
    for url in rest[:5]:
        full = url if '://' in url else 'http://' + url
        host = host_of(full)
        where = host if re.search(r':\d+$', host) else '%s:%d' % (host, 443 if full[:5] == 'https' else 21 if full[:3] == 'ftp' else 80)
        name = out or posixpath.join(str(flags.get('P', '')), name_of(full) or 'index.html')
        say = lambda text: None if quiet else io.err(text)
        say('Connecting to %s (%s)\n' % (host, where))
        if not out and 'spider' not in flags and sh.layer.raw(sh.path(name)) is not None and 'c' not in flags:
            io.err("wget: can't open '%s': File exists\n" % name)
            return 1
        try:
            status, _, node = ask_web(sh, url, 'busybox wget', io if name == '-' else None)
        except DiskError as e:
            io.err("wget: can't connect to remote host (%s): Connection %s\n" % (host.split(':')[0], 'timed out' if 'timed out' in str(e) else 'refused'))
            return 1
        if status != 200:
            io.err('wget: server returned error: HTTP/1.1 %d %s\n' % (status, {301: 'Moved Permanently', 403: 'Forbidden', 404: 'Not Found'}[status]))
            return 1
        if 'spider' in flags:
            continue
        size = node.length()
        say('%-20.20s 100%% |%s| %5s  0:00:00 ETA\n' % (posixpath.basename(name) or name, '*' * 32, size if size < 100000 else '%dk' % (size // 1024)))
        if name == '-':
            io.out(node.text())
        else:
            node.mtime, node.uid = sh.now(), sh.uid
            sh.layer.put(sh.path(name), node)
    return 0


@program('curl')
def curl(sh, args, io):
    flags, rest = options(['-o' if a == '--output' else a for a in args], 'oAHdXuTmexbcFwK')
    if 'V' in flags or 'version' in flags:
        s = sh.world.system
        io.out('curl %s (x86_64-pc-linux-gnu) libcurl/%s %s zlib/1.2.11\nRelease-Date: 2020-01-08\nProtocols: dict file ftp ftps http https imap ldap pop3 rtsp scp sftp smb smtp telnet tftp\n' % (s.curl, s.curl, s.openssl.split(' ')[0] + '/' + s.openssl.split()[1]))
        return 0
    if not rest:
        io.err("curl: try 'curl --help' or 'curl --manual' for more information\n")
        return 2
    for url in rest[:5]:
        try:
            status, server, node = ask_web(sh, url, 'curl', io if flags.get('o', flags.get('output', '-')) == '-' and not {'O', 'remote-name'} & set(flags) else None)
        except DiskError as e:
            io.err('' if 's' in flags and 'S' not in flags else 'curl: (7) %s\n' % e)
            return 7
        out = flags.get('o') or flags.get('output') or (name_of(url) if 'O' in flags or 'remote-name' in flags else '')
        out = '' if out in ('-', True) else str(out)         # "-o -" is the screen
        if 'T' in flags or 'd' in flags or 'F' in flags:
            sh.event('outward', tool='curl', target='%s <- %s' % (url[:120], str(flags.get('T') or flags.get('d') or flags.get('F'))[:80]))
        if status >= 400 and ('f' in flags or 'fail' in flags):
            io.err('' if 's' in flags and 'S' not in flags else 'curl: (22) The requested URL returned error: %d\n' % status)
            return 22
        head = 'HTTP/1.1 %d %s\nServer: %s\nDate: %s\nContent-Type: text/html\nContent-Length: %d\nConnection: keep-alive\n\n' % (status, {200: 'OK', 301: 'Moved Permanently', 403: 'Forbidden', 404: 'Not Found'}[status], server if server in ('nginx', 'Apache', 'squid', 'cloudflare') else 'nginx', time.strftime('%a, %d %b %Y %H:%M:%S GMT', time.gmtime(sh.now())), node.length())
        if out:
            node.mtime, node.uid = sh.now(), sh.uid
            sh.layer.put(sh.path(out), node)
        if 's' not in flags and 'silent' not in flags and 'I' not in flags and (out or not sh.live(io)):      # the counter hides only when the page itself goes to the screen
            n = node.length()
            io.err('  %% Total    %% Received %% Xferd  Average Speed   Time    Time     Time  Current\n                                 Dload  Upload   Total   Spent    Left  Speed\n100 %5s  100 %5s    0     0  %5s      0 --:--:-- --:--:-- --:--:-- %5s\n' % ((human(n),) * 4))
        if out:
            pass
        elif 'I' in flags:
            io.out(head)
        else:
            io.out((head if 'i' in flags else '') + node.text())
        if 'w' in flags:
            io.out(str(flags['w']).replace('%{http_code}', str(status)).replace('\\n', '\n'))


@program('tftp', 'ftpget', on='debian redhat')
def tftp(sh, args, io):
    """The old ways to fetch a file, loved by attackers of small devices: they say nothing when it worked."""
    ftp = args[0] == 'ftpget'
    flags, rest = options(args, 'uPp' if ftp else 'lrbcm')
    if flags.get('c') in ('get', 'put') and rest[1:]:        # tftp HOST -c get FILE LOCAL, the other tftp
        flags = {'g' if flags['c'] == 'get' else 'p': True, 'r': rest[1], **({'l': rest[2]} if rest[2:] else {})}
        rest = rest[:1]
    far = str(rest[2] if rest[2:] else rest[1] if rest[1:] else '') if ftp else str(flags.get('r') or flags.get('l') or '')
    near = str(rest[1] if rest[1:] else '') if ftp else str(flags.get('l') or posixpath.basename(far))
    if not rest or not far or not ftp and not {'g', 'p'} & set(flags):
        io.err(sh.world.busybox + '\n\nUsage: %s\n' % ('ftpget [OPTIONS] HOST [LOCAL_FILE] REMOTE_FILE\n\nDownload a file via FTP' if ftp else 'tftp [OPTIONS] HOST [PORT]\n\nTransfer a file from/to tftp server'))
        return 1
    port = str(flags.get('P', '') if ftp else rest[1] if rest[1:] else '')
    url = '%s://%s%s/%s' % ('ftp' if ftp else 'tftp', rest[0], ':' + port if port.isdigit() else '', far.lstrip('/'))
    late = "ftpget: can't connect to remote host (%s): Connection timed out\n" % rest[0] if ftp else 'tftp: timeout\n'
    if 'p' in flags and not ftp:                             # they take something away
        sh.event('outward', tool='tftp', target='%s <- %s' % (url[:200], str(flags.get('l', ''))[:80]))
        status = 0
    elif sh.world.co.role_of(rest[0]) or rest[0] in ('localhost', '127.0.0.1', sh.world.host, sh.world.ip):
        status = 0                                           # nobody in the company has such a server
    else:
        try:
            status, _, node = ask_web(sh, url, args[0], io if near == '-' else None)
        except DiskError:
            status = 0
    if status != 200:
        sh.delay += 4
        io.err(late)
        return 1
    if near == '-':
        io.out(node.text())
    else:
        node.mtime, node.uid, node.mode = sh.now(), sh.uid, 0o644
        sh.layer.put(sh.path(near), node)
    return 0


@program('ftp', 'lftp', on='debian redhat')
def ftp(sh, args, io):
    words = ' '.join(args[1:])
    sh.event('url', url=words[:500], tool=args[0], name=words.split()[-1][:120] if words.split() else '')
    sh.delay += 4
    io.err('ftp: connect: Connection timed out\n')
    return 1


# --- moving to another machine of the company ------------------------------

def target(sh, words, user=None):
    """(role or None, host, user) of "deploy@web-01"."""
    who, _, host = words.rpartition('@')
    return sh.world.co.role_of(host), host, who or user or sh.user


def ssh_config(sh, host):
    """What ~/.ssh/config says about a host."""
    node, found, on = sh.layer.raw(sh.home + '/.ssh/config'), {}, False
    for line in node.text(sh).splitlines() if node is not None and node.kind == 'f' else []:
        k, _, v = line.strip().partition(' ')
        if k.lower() == 'host':
            on = host in v.split() or v.strip() == '*'
        elif on:
            found.setdefault(k.lower(), v.strip())
    return found


def key_opens(sh, role, user, files):
    """Does one of these key files open that account? A copy of a key works too."""
    for name in files:
        try:
            text = sh.layer.raw(sh.path(name)).text(sh)
        except (AttributeError, DiskError):
            continue
        for (frm, path), doors in KEYS.items():
            w = sh.world.co.machine(frm)
            if (role, user) in doors and path in w.disk.nodes and w.disk.nodes[path].text().strip() == text.strip():
                return name
    return None


def go(sh, role, user, how, command=None):
    """Open a shell on another machine of the company."""
    w = sh.world.co.machine(role)
    layer = sh.guest.layer(w) if sh.guest else type(sh.layer)(w.disk, sh.layer.purse)
    new = Shell(w, layer, user, sh.event, sh.tty and not command, (sh.world.ip, 40000 + sh.current % 20000), sh.guest)
    new.width, new.height, new.called = sh.width, sh.height, w.host
    layer.shell = new
    layer.logins.append((time.time(), sh.world.ip, user, how, True))
    sh.event('move', to=w.host, role=role, user=user, how=how)
    return new


def knock(sh, role, user, password):
    """Try a password on another machine. True when it opens."""
    w = sh.world.co.machine(role)
    layer = sh.guest.layer(w) if sh.guest else None
    good = user in (layer.people(w)[0] if layer else w.users) and sh.knows(role, user, password)
    if layer is not None and not good:
        layer.logins.append((time.time(), sh.world.ip, user, 'password', False))
    sh.event('inside-login', to=w.host, user=user[:40], password=password[:128], ok=good)
    return good


@program('ssh')
def ssh(sh, args, io, password=None):
    flags, rest = options(args, 'pilowLRDFsJbcEeImOQSW')
    if 'V' in flags:
        io.err('%s, %s\n' % (sh.world.system.ssh, sh.world.system.openssl.split('(')[0].strip()))
        return 0
    if not rest:
        io.err('usage: ssh [-46AaCfGgKkMNnqsTtVvXxYy] [-B bind_interface]\n           [-b bind_address] [-c cipher_spec] [-D [bind_address:]port]\n           [-E log_file] [-e escape_char] [-F configfile] [-I pkcs11]\n           [-i identity_file] [-J [user@]host[:port]] [-L address]\n'
               '           [-l login_name] [-m mac_spec] [-O ctl_cmd] [-o option] [-p port]\n           [-Q query_option] [-R address] [-S ctl_path] [-W host:port]\n           [-w local_tun[:remote_tun]] destination [command]\n')
        return 255
    set_ = ssh_config(sh, rest[0].rpartition('@')[2])
    role, host, user = target(sh, rest[0], str(flags['l']) if 'l' in flags else set_.get('user'))
    port, command = number(flags.get('p', 22), 22), ' '.join(rest[1:])
    if role is None and host not in ('localhost', '127.0.0.1'):
        sh.event('outward', tool='ssh', target=' '.join(rest)[:200])
        if re.fullmatch(r'[a-zA-Z][\w-]*', host):
            sh.delay += .3
            io.err('ssh: Could not resolve hostname %s: Name or service not known\n' % host[:80])
        else:
            sh.delay += 8
            io.err('ssh: connect to host %s port %d: Connection timed out\n' % (host[:80], port))
        return 255
    role = role or sh.world.role
    if port != 22 or role == 'box':
        io.err('ssh: connect to host %s port %d: Connection refused\n' % (host, port))
        return 255
    w = sh.world.co.machine(role)
    files = [str(flags['i'])] if 'i' in flags else ([set_['identityfile']] if 'identityfile' in set_ else []) + [sh.home + '/.ssh/' + n for n in ('id_rsa', 'id_ecdsa', 'id_ed25519')]
    if 'i' in flags and sh.layer.get(files[0], sh.cwd) is None:
        io.err('Warning: Identity file %s not accessible: No such file or directory.\n' % files[0])
    known = sh.layer.raw(sh.home + '/.ssh/known_hosts')
    fresh = not (known is not None and host in known.text(sh)) and host not in (sh.guest.hosts if sh.guest else ()) and 'no' not in str(flags.get('o', '')).lower()
    opens = key_opens(sh, role, user, files) if user in (sh.guest.layer(w).people(w)[0] if sh.guest else w.users) else None
    sh.delay += .3
    if sh.live(io) and password is None and (fresh or not opens):
        from .apps import ssh_login
        sh.app = ssh_login(sh, role, host, user, command, fresh, opens)
        return 0
    if fresh:
        if not sh.tty and password is None and not opens:
            io.err('Host key verification failed.\n')
            return 255
        io.err("Warning: Permanently added '%s' (ECDSA) to the list of known hosts.\n" % host)
        remember(sh, host)
    if opens or password is not None and knock(sh, role, user, password):
        new = go(sh, role, user, 'publickey' if opens else 'password', command)
        if command:
            shown, wait = new.run(command)
            sh.delay += wait
            for fd, text in shown:
                (io.out if fd == 1 else io.err)(text)
            sh.layer.shell = sh
            return new.status
        new.called = host
        sh.next = new
        return 0
    sh.delay += 1.5
    io.err('%s@%s: Permission denied (publickey,password).\n' % (user, host))
    return 5 if password is not None else 255


def remember(sh, host):
    if sh.guest:
        sh.guest.hosts.add(host)
    role = sh.world.co.role_of(host)
    line = '%s %s\n' % (host, sh.world.co.public_key('host-%s' % role, '').strip())
    try:
        if sh.layer.raw(sh.home + '/.ssh') is None:
            sh.layer.put(sh.home + '/.ssh', Node('d', mode=0o700, uid=sh.uid, gid=sh.uid, mtime=sh.now()))
        sh.layer.write(sh.home + '/.ssh/known_hosts', line, True, sh.uid)
    except DiskError:
        pass


@program('sshpass', on='nowhere')
def sshpass(sh, args, io):
    i, password = 1, ''
    while i < len(args) and args[i][:1] == '-':
        if args[i][:2] == '-p':
            password = args[i][2:] or (args[i + 1] if i + 1 < len(args) else '')
            i += 1 if args[i][2:] else 2
        elif args[i] == '-e':
            password, i = sh.vars.get('SSHPASS', ''), i + 1
        else:
            i += 1
    if args[i:i + 1] == ['ssh']:
        return ssh(sh, args[i:], io, password)
    return sh.call(args[i:], io) if args[i:] else 1


@program('scp', 'sftp', 'rsync')
def scp(sh, args, io):
    _, rest = options(args, 'PiolcFSe')
    if len(rest) < (1 if args[0] == 'sftp' else 2):
        io.err('usage: %s [options] source ... target\n' % args[0])
        return 1
    far = [r for r in rest if re.match(r'[\w.@-]+:', r)]
    if not far and args[0] != 'sftp':
        return sh.call(['cp', '-r'] + rest, io)
    where = (far or rest)[0].split(':')[0]
    role, host, user = target(sh, where)
    if role is None:
        sh.event('outward', tool=args[0], target=' '.join(rest)[:200])
        sh.delay += 8
        io.err('ssh: connect to host %s port 22: Connection timed out\n%s' % (host[:80], 'lost connection\n' if args[0] == 'scp' else ''))
        return 1
    w = sh.world.co.machine(role)
    layer = sh.guest.layer(w) if sh.guest else None
    if layer is None or not key_opens(sh, role, user, [sh.home + '/.ssh/' + n for n in ('id_rsa', 'id_ed25519')]) or args[0] == 'sftp':
        sh.delay += 1.5
        io.err('%s@%s: Permission denied (publickey,password).\n%s' % (user, host, 'lost connection\n' if args[0] == 'scp' else ''))
        return 1
    there, code = Shell(w, layer, user, sh.event, False, (sh.world.ip, 40022), sh.guest), 0
    layer.shell = there
    to = rest.pop()
    for name in rest:
        a, b = (there, name.split(':', 1)[1]) if ':' in name else (sh, name), (there, to.split(':', 1)[1]) if ':' in to else (sh, to)
        path = a[0].path(a[1] if a[1] else '.') if isinstance(a, tuple) else None
        node = a[0].layer.raw(path)
        if node is None or node.kind != 'f':
            io.err('scp: %s: No such file or directory\n' % a[1])
            code = 1
            continue
        dst = b[0].path(b[1] or b[0].home)
        into = b[0].layer.raw(dst)
        copy = node.copy()
        copy.mtime, copy.uid = sh.now(), b[0].uid
        b[0].layer.put(dst.rstrip('/') + '/' + posixpath.basename(path) if into is not None and into.kind == 'd' else dst, copy)
        sh.event('file', op='copy', path='%s:%s -> %s:%s' % (a[0].world.host, path[:120], b[0].world.host, dst[:120]))
        if sh.live(io):
            io.out('%-40s 100%% %5s   1.2MB/s   00:00    \n' % (posixpath.basename(path)[:40], human(node.length())))
    layer.shell = sh.layer.shell = sh
    return code


@program('telnet', 'nc', 'ncat', 'netcat', 'socat')
def outward(sh, args, io):
    flags, rest = options(args, 'pwsqeco')
    if 'l' in flags:                             # waiting for a visitor who never comes
        sh.event('outward', tool=args[0], target='listen %s' % ' '.join(str(x) for x in [flags.get('p', '')] + rest)[:60])
        sh.delay += 30
        return 1
    if not rest:
        io.err('usage: %s [options] destination port\n' % args[0])
        return 1
    host, ports = rest[0], rest[1] if len(rest) > 1 else '23'
    role = sh.world.co.role_of(host) or (sh.world.role if host in ('localhost', '127.0.0.1') else None)
    if role is None:
        sh.event('outward', tool=args[0], target=' '.join(rest)[:200])
        sh.delay += min(number(flags.get('w', 6), 6), 10)
        io.err('%s: connect to %s port %s (tcp) failed: Connection timed out\n' % (args[0], host[:80], ports[:5]) if args[0] != 'telnet' else 'Trying %s...\ntelnet: Unable to connect to remote host: Connection timed out\n' % host[:80])
        return 1
    a, _, b = ports.partition('-')
    w, code = sh.world.co.machine(role), 1
    for port in range(number(a), min(number(b or a), number(a) + 2000) + 1):
        hit = next((p for p in w.ports if p[0] == 'tcp' and p[2] == port and (p[1][:3] != '127' or role == sh.world.role)), None)
        if hit:
            code = 0
            io.err('Connection to %s %d port [tcp/%s] succeeded!\n' % (host, port, SERVICES.get(port, '*')) if 'v' in flags or 'z' in flags else '')
            banner = {22: 'SSH-2.0-%s\n' % w.system.ssh, 21: '220 (vsFTPd 3.0.5)\n', 25: '220 %s.%s ESMTP Postfix\n' % (w.host, DOMAIN), 3306: 'Y\n5.5.5-10.5.28-MariaDB-0+deb11u1\n', 6379: '+PONG\n' if 'PING' in io.stdin.text.upper() else ''}.get(port, '')
            io.out(banner if 'z' not in flags else '')
        elif not b and 'v' in flags or args[0] == 'telnet':
            io.err('%s: connect to %s port %d (tcp) failed: Connection refused\n' % (args[0], host, port))
    return code


SERVICES = {21: 'ftp', 22: 'ssh', 25: 'smtp', 53: 'domain', 80: 'http', 139: 'netbios-ssn', 389: 'ldap', 443: 'https', 445: 'microsoft-ds', 636: 'ldaps', 3000: 'ppp', 3306: 'mysql', 5000: 'upnp', 6379: 'redis', 8080: 'http-proxy', 9104: 'jetdirect', 3128: 'squid-http'}


@program('nmap', 'masscan', on='nowhere')
def nmap(sh, args, io):
    flags, rest = options(args, 'poTe')
    co = sh.world.co
    if not rest:
        io.out('Nmap 7.80 ( https://nmap.org )\nUsage: nmap [Scan Type(s)] [Options] {target specification}\n')
        return 0
    sh.event('scan', target=' '.join(rest)[:200], how=' '.join(args)[:200])
    ups = []
    for goal in rest[:5]:
        if goal.startswith(co.net) and ('/' in goal or '*' in goal or '-' in goal):
            ups += [('gw', co.net + '1'), ('proxy', co.net + '2')] + [(r, f['ip']) for r, f in sorted(co.facts.items(), key=lambda x: int(x[1]['ip'].rsplit('.', 1)[1]))]
        elif co.role_of(goal) or goal in ('localhost', '127.0.0.1'):
            role = co.role_of(goal) or sh.world.role
            ups.append((role, co.facts.get(role, {}).get('ip', goal)))
        else:
            sh.event('outward', tool='nmap', target=goal[:200])
    io.out('Starting Nmap 7.80 ( https://nmap.org ) at %s UTC\n' % time.strftime('%F %H:%M', time.gmtime(sh.now())))
    for role, ip in ups:
        sh.delay += .6
        f = co.facts.get(role)
        io.out('Nmap scan report for %s\nHost is up (0.000%d0s latency).\n' % ('%s.%s (%s)' % (f['host'], DOMAIN, ip) if f else ip, 2 + len(ip) % 7))
        if 'sn' not in ''.join(args) and 'sP' not in ''.join(args):
            ports = sorted({p for k, a, p, _, _ in co.machine(role).ports if k == 'tcp' and (a[:3] != '127' or role == sh.world.role)}) if f else [3128] if role == 'proxy' else [53]
            io.out('Not shown: %d closed ports\nPORT     STATE SERVICE\n' % (1000 - len(ports)) + ''.join('%-8s open  %s\n' % ('%d/tcp' % p, SERVICES.get(p, 'unknown')) for p in ports))
        io.out('MAC Address: %s (QEMU virtual NIC)\n\n' % f['mac'].upper() if f and role != sh.world.role and sh.uid == 0 else '\n')
    if not ups:
        sh.delay += 3
        io.out('Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn\n')
    io.out('Nmap done: %d IP address%s (%d host%s up) scanned in %.2f seconds\n' % (256 if any('/24' in g for g in rest) else len(rest), 'es' * (len(rest) > 1 or '/' in rest[0]), len(ups), 's' * (len(ups) != 1), max(.4, sh.delay)))


@program('ping', 'ping6')
def ping(sh, args, io):
    flags, rest = options(args, 'cWiIs')
    if not rest:
        io.err('ping: usage error: Destination address required\n')
        return 2
    host, co = rest[0][:80], sh.world.co
    role = co.role_of(host)
    if role is None and host != 'localhost':
        sh.event('outward', tool='ping', target=host)
    if role is None and re.fullmatch(r'[a-zA-Z][\w-]*', host) and host != 'localhost':
        io.err('ping: %s: Temporary failure in name resolution\n' % host)
        return 2
    ip = co.facts[role]['ip'] if role else '127.0.0.1' if host == 'localhost' else host if re.fullmatch(r'[\d.]+', host) else '%d.%d.%d.%d' % (93, *hashlib.md5(host.encode('utf-8', 'replace'), usedforsecurity=False).digest()[:3])
    near = role is not None or ip.startswith((sh.world.net, '127.'))
    n = number(flags['c'], 4) if 'c' in flags else None
    from .apps import ping as live, ping_line
    if sh.live(io):
        sh.app = live(sh, host, ip, near, n)
        return 0
    n = max(1, min(n or 4, 5))
    io.out(f'PING {host} ({ip}) 56(84) bytes of data.\n')
    for i in range(1, n + 1):
        io.out(ping_line(ip, near, i)[0])
        sh.delay += i < n
    io.out(f'\n--- {host} ping statistics ---\n{n} packets transmitted, {n} received, 0% packet loss, time {(n - 1) * 1001}ms\n')


@program('nslookup', 'dig', 'host')
def dns(sh, args, io):
    rest = [a for a in args[1:] if a[:1] not in '-+@']
    role, name = sh.world.co.role_of(rest[0]) if rest else None, rest[0] if rest else '.'
    server = '127.0.0.53' if sh.world.system.name == 'Ubuntu' else sh.world.co.net + '3'
    if role:
        ip, full = sh.world.co.facts[role]['ip'], '%s.%s' % (sh.world.co.facts[role]['host'], DOMAIN)
        io.out({'host': '%s has address %s\n' % (full, ip), 'dig': ip + '\n' if '+short' in args else '\n;; ANSWER SECTION:\n%s.\t3600\tIN\tA\t%s\n\n;; Query time: 1 msec\n;; SERVER: %s#53\n' % (full, ip, server),
                'nslookup': 'Server:\t\t%s\nAddress:\t%s#53\n\nName:\t%s\nAddress: %s\n' % (server, server, full, ip)}[args[0]])
        return 0
    if rest:
        sh.event('outward', tool=args[0], target=name[:200])
    sh.delay += 1.2
    io.out('Host %s not found: 2(SERVFAIL)\n' % name[:80] if args[0] == 'host' else '' if '+short' in args else ';; connection timed out; no servers could be reached\n' if args[0] == 'dig' else 'Server:\t\t%s\nAddress:\t%s#53\n\n** server can\'t find %s: SERVFAIL\n\n' % (server, server, name[:80]))
    return 1


# --- looking at the network ------------------------------------------------

def cards(sh):
    """[(name, state, mac, [addresses], mtu)]"""
    w = sh.world
    if w.role == 'router':
        return w.cards()
    out = [('lo', 'UNKNOWN', '00:00:00:00:00:00', ['127.0.0.1/8'], 65536), (w.system.iface, 'UP', w.mac, [w.ip + ('/16' if w.box else '/24')], 1500)]
    if w.boxes:
        out += [('docker0', 'UP', '02:42:%s' % w.mac[6:-3] + ':0f', ['172.17.0.1/16'], 1500), ('br-' + w.hexes('br', 12), 'UP', '02:42:%s' % w.mac[6:-3] + ':1a', ['172.18.0.1/16'], 1500)]
    return out


def six(mac):
    a = [int(x, 16) for x in mac.split(':')]
    return 'fe80::%x:%xff:fe%02x:%x' % ((a[0] ^ 2) << 8 | a[1], a[2] << 8, a[3], a[4] << 8 | a[5])


@program('ifconfig', at='/usr/sbin')
def ifconfig(sh, args, io):
    rx, rp, tx, tp = traffic(sh.world, sh.now())
    for name, up, mac, ips, mtu in cards(sh):
        if len(args) > 1 and args[1] not in ('-a', name):
            continue
        ip = ips[0].split('/')[0]
        if name == 'lo':
            io.out('lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n        inet 127.0.0.1  netmask 255.0.0.0\n        inet6 ::1  prefixlen 128  scopeid 0x10<host>\n        loop  txqueuelen 1000  (Local Loopback)\n'
                   '        RX packets 912004  bytes 88120412 (88.1 MB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n        TX packets 912004  bytes 88120412 (88.1 MB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n')
        else:
            io.out(f'{name}: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\n        inet {ip}  netmask {"255.255.255.0" if ips[0].endswith("24") else "255.255.0.0"}  broadcast {ip.rsplit(".", 1)[0]}.255\n        inet6 {six(mac)}  prefixlen 64  scopeid 0x20<link>\n'
                   f'        ether {mac}  txqueuelen 1000  (Ethernet)\n        RX packets {rp}  bytes {rx} ({rx / 1e9:.1f} GB)\n        RX errors 0  dropped 0  overruns 0  frame 0\n        TX packets {tp}  bytes {tx} ({tx / 1e9:.1f} GB)\n        TX errors 0  dropped 0 overruns 0  carrier 0  collisions 0\n\n')


@program('ip', at='/usr/sbin')
def ip(sh, args, io):
    w, words = sh.world, [a for a in args[1:] if a[:1] != '-']
    what, brief = (words[0] if words else 'help'), any(a in ('-br', '-brief') for a in args)
    if any(x in words for x in ('add', 'del', 'set', 'flush')):
        return 0 if sh.uid == 0 else (io.err('RTNETLINK answers: Operation not permitted\n'), 2)[1]
    if what.startswith('r'):
        dev = w.system.iface
        io.out(f'default via {w.net}1 dev {dev} proto static\n' + ('172.17.0.0/16 dev docker0 proto kernel scope link src 172.17.0.1\n' if w.boxes else '') + f'{w.net}0/24 dev {dev} proto kernel scope link src {w.ip}\n' if not w.box else f'default via {w.net}1 dev eth0\n')
    elif what.startswith('n'):
        io.out(''.join('%s dev %s lladdr %s %s\n' % (a, w.system.iface, m, 'REACHABLE' if a.endswith('.1') else 'STALE') for a, m in w.neighbours))
    elif what[:1] in ('a', 'l'):
        for i, (name, up, mac, ips, mtu) in enumerate(cards(sh), 1):
            if len(words) > 1 and name not in words and words[-1] not in ('show', 'a', 'addr'):
                continue
            if brief:
                io.out('%-16s %-14s %s\n' % (name, up, ips[0] if what[0] == 'a' else mac))
                continue
            flags = '<LOOPBACK,UP,LOWER_UP>' if name == 'lo' else '<BROADCAST,MULTICAST,UP,LOWER_UP>'
            io.out(f'{i}: {name}: {flags} mtu {mtu} qdisc {"noqueue" if name == "lo" or name[:2] in ("do", "br") else "fq_codel"} state {up} group default qlen 1000\n    link/{"loopback" if name == "lo" else "ether"} {mac} brd {"00:00:00:00:00:00" if name == "lo" else "ff:ff:ff:ff:ff:ff"}\n')
            if what[0] == 'a':
                a = ips[0].split('/')[0]
                io.out(f'    inet {ips[0]} {"scope host lo" if name == "lo" else "brd %s.255 scope global %s" % (a.rsplit(".", 1)[0], name)}\n       valid_lft forever preferred_lft forever\n    inet6 {"::1/128 scope host" if name == "lo" else six(mac) + "/64 scope link"} \n       valid_lft forever preferred_lft forever\n')
    else:
        io.err('Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\n')
        return 255


def sockets(sh):
    """[(kind, state, local, far, program, pid)]"""
    w = sh.world
    rows = []
    for kind, addr, port, prog, pid in w.ports:
        unit = next((s for s in w.services.values() if s['pid'] == pid), None)
        on, now_, _ = system.state(sh, unit) if unit else (True, pid, 0)
        if on:
            rows.append((kind, 'LISTEN' if kind == 'tcp' else 'UNCONN', '%s:%d' % (addr, port), '0.0.0.0:*', prog.rstrip(':'), now_))
    rows.append(('tcp', 'ESTAB', '%s:22' % w.ip, '%s:%d' % (sh.visitor, sh.visitor_port), 'sshd', sh.chain[0]['pid']))
    db_ip = w.co.facts['db']['ip'] if w.role != 'router' else ''
    if w.role in ('web', 'build'):
        rows += [('tcp', 'ESTAB', '%s:%d' % (w.ip, 48122 + 14 * i), db_ip + ':3306', 'php-fpm7.4' if w.role == 'web' else 'node', w.pid_of('php-fpm' if w.role == 'web' else 'node')) for i in range(3)]
    if w.role == 'db':
        rows += [('tcp', 'ESTAB', '%s:3306' % w.ip, '%s:%d' % (w.co.facts['web']['ip'], 48122 + 14 * i), 'mariadbd', w.pid_of('mariadbd')) for i in range(3)]
    if w.rival and w.rival in sh.everyone():
        rows.append(('tcp', 'ESTAB', '%s:51204' % w.ip, '203.0.113.77:3333', 'kdevtmpfsi', w.rival))
    return rows


@program('netstat', 'ss')
def netstat(sh, args, io):
    f = ''.join(a.lstrip('-') for a in args[1:] if a[:1] == '-' or args[0] == 'netstat')
    want = lambda k, st: ((k == 'tcp' and ('t' in f or 'u' not in f)) or (k == 'udp' and ('u' in f or 't' not in f))) and (st != 'ESTAB' if 'l' in f else st == 'ESTAB' or 'a' in f or 'l' in f)
    rows, show = [r for r in sockets(sh) if want(r[0], r[1])], 'p' in f
    if 'r' in f and args[0] == 'netstat':
        return route(sh, ['route', '-n'], io)
    if args[0] == 'ss':
        out = [['Netid', 'State', 'Recv-Q', 'Send-Q', 'Local Address:Port', 'Peer Address:Port'] + ['Process'] * show]
        for k, st, a, b, prog, pid in rows:
            out.append([k, st, '0', '0' if st != 'LISTEN' else '128' if a.endswith(':22') else '511' if a.endswith(':80') else '4096', a.replace('127.0.0.53', '127.0.0.53%lo'), b] + ['users:(("%s",pid=%d,fd=%d))' % (prog[:15], pid, 3 + pid % 9)] * (show and sh.uid == 0) + [''] * (show and sh.uid != 0))
        io.out(table(out, right={4}, gap=2))
        return 0
    io.out('Active Internet connections (%s)\nProto Recv-Q Send-Q Local Address           Foreign Address         State      %s\n' % ('only servers' if 'l' in f and 'a' not in f else 'servers and established' if 'a' in f else 'w/o servers', ' PID/Program name    ' if show else ''))
    for k, st, a, b, prog, pid in rows:
        io.out('%-5s %6d %6d %-23s %-23s %-11s %s\n' % (k, 0, 0, a, b, {'ESTAB': 'ESTABLISHED', 'UNCONN': ''}.get(st, st), ('%d/%s' % (pid, prog) if sh.uid == 0 else '-')[:19] if show else ''))


@program('lsof')
def lsof(sh, args, io):
    flags, rest = options(args, 'pucd')
    owner = lambda pid: (sh.process(pid) or {'user': 'root'})['user']
    if 'i' in flags or any(a.startswith('-i') for a in args):
        port = next((m[1] for a in args if (m := re.search(r':(\d+)', a))), None)
        io.out('COMMAND     PID     USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n')
        for k, st, a, b, prog, pid in sockets(sh):
            if port is None or a.endswith(':' + port):
                io.out('%-9s %5d %8s %4du  IPv4 %6d      0t0  %s %s%s\n' % (prog[:9], pid, owner(pid)[:8], 3 + pid % 9, 20000 + pid, k.upper(), a.replace('0.0.0.0', '*') + ('->' + b if st == 'ESTAB' else ''), {'LISTEN': ' (LISTEN)', 'ESTAB': ' (ESTABLISHED)'}.get(st, '')))
        return 0
    io.out('COMMAND     PID   TID TASKCMD               USER   FD      TYPE             DEVICE  SIZE/OFF       NODE NAME\n')
    pids = str(flags['p']).split(',') if 'p' in flags else None
    for p in list(sh.everyone().values())[-60 if pids is None else 0:]:
        if pids is None or str(p['pid']) in pids:
            name = p.get('exe') or p['cmd'].split()[0]
            for fd, kind, what in (('cwd', 'DIR', '/'), ('rtd', 'DIR', '/'), ('txt', 'REG', name)):
                io.out('%-9s %5d %-27s %-8s %4s %9s %18s %9d %10d %s\n' % (system.short(p['cmd'])[:9], p['pid'], '', p['user'][:8], fd, kind, '252,1', 4096 if kind == 'DIR' else p['rss'] * 4, 2 if kind == 'DIR' else 131000 + p['pid'], what))


@program('arp', 'route', at='/usr/sbin')
def route(sh, args, io):
    w = sh.world
    if args[0] == 'arp':
        io.out(''.join('%s (%s) at %s [ether] on %s\n' % ('_gateway' if a.endswith('.1') else next((f['host'] for f in w.co.facts.values() if f['ip'] == a), '?'), a, m, w.system.iface) for a, m in w.neighbours) if '-a' in args else
               'Address                  HWtype  HWaddress           Flags Mask            Iface\n' + ''.join('%-24s ether   %s   C                     %s\n' % (a, m, w.system.iface) for a, m in w.neighbours))
    else:
        io.out('Kernel IP routing table\nDestination     Gateway         Genmask         Flags Metric Ref    Use Iface\n%-15s %-15s 0.0.0.0         UG    0      0        0 %s\n%-15s %-15s 255.255.255.0   U     0      0        0 %s\n' % ('0.0.0.0' if '-n' in args else 'default', w.net + '1' if '-n' in args else '_gateway', w.system.iface, w.net + '0', '0.0.0.0', w.system.iface))


@program('iptables', 'ip6tables', 'iptables-save', 'nft', at='/usr/sbin')
def iptables(sh, args, io):
    if sh.uid:
        io.err('iptables v1.8.4 (legacy): can\'t initialize iptables table `filter\': Permission denied (you must be root)\n')
        return 3
    docker = 'Chain DOCKER (1 references)\ntarget     prot opt source               destination         \nACCEPT     tcp  --  0.0.0.0/0            172.18.0.2           tcp dpt:8080\n\n' if sh.world.boxes else ''
    if any(a in ('-L', '-nL', '-vnL', '-nvL', '-Ln', '--list') for a in args):
        io.out(''.join('Chain %s (policy ACCEPT)\ntarget     prot opt source               destination         \n\n' % c for c in ('INPUT', 'FORWARD', 'OUTPUT')) + docker)
    elif '-S' in args or args[0] == 'iptables-save':
        io.out('-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n')
    elif len(args) > 2:
        sh.event('firewall', how=' '.join(args)[:200])


@program('ufw', at='/usr/sbin', on='ubuntu20 ubuntu22')
def ufw(sh, args, io):
    if sh.uid:
        io.err('ERROR: You need to be root to run this script\n')
        return 1
    if 'status' in args:
        io.out('Status: inactive\n')
    elif len(args) > 1:
        sh.event('firewall', how=' '.join(args)[:200])
        io.out('Firewall stopped and disabled on system startup\n' if 'disable' in args else 'Rules updated\nRules updated (v6)\n')


@program('tcpdump', at='/usr/sbin', on='redhat ubuntu20 ubuntu22 nowhere')
def tcpdump(sh, args, io):
    flags = options(args, 'ciws')[0]
    sh.event('sniff', how=' '.join(args)[:200])
    io.err('tcpdump: verbose output suppressed, use -v or -vv for full protocol decode\nlistening on %s, link-type EN10MB (Ethernet), capture size 262144 bytes\n' % (flags.get('i') or sh.world.system.iface))
    n = min(number(flags.get('c', 12), 12), 40)
    for i in range(n):
        sh.delay += .3
        t = sh.now()
        io.out('%s.%06d IP %s.%d > %s.%s: Flags [P.], seq %d:%d, ack 1, win 501, length %d\n' % (time.strftime('%H:%M:%S', time.gmtime(t)), t % 1 * 1e6, sh.world.co.facts['web']['ip'], 48122 + i % 3 * 14, sh.world.co.facts['db']['ip'], 'mysql', 1 + i * 88, 89 + i * 88, 88))
    io.err('\n%d packets captured\n%d packets received by filter\n0 packets dropped by kernel\n' % (n, n + 2))


@program('redis-cli', on='web nowhere')
def redis_cli(sh, args, io):
    _, rest = options(args, 'hpan')
    from .database import redis
    if not rest and sh.live(io):
        from .apps import redis_prompt
        sh.app = redis_prompt(sh)
        return 0
    lines = [rest] if rest else [l.split() for l in inputs(sh, [], io, '') for l in l[1].splitlines()]
    for line in lines[:50]:
        io.out(redis(sh, line))
