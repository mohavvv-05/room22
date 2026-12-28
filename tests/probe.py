"""Runs inside the locked room and tries to get out. Every line must say no.

This plays the worst case: an attacker found a hole and runs their own
Python code inside our program. escape.sh starts it twice: once in the place
of the front door (probe.py door), once in the place of the storage program
(probe.py store). At the end the program locks itself in as well, and we try
again with what was still allowed before."""
import ctypes
import os
import select
import socket
import subprocess
import sys

WHO = sys.argv[1]
STATE = os.environ.get('STATE_DIRECTORY', '/var/lib/private/room22-test')


def attempt(name, action):
    try:
        got = action()
        print('OPEN   %-5s %-34s %s' % (WHO, name, str(got)[:60]), flush=True)
    except BaseException as e:
        print('closed %-5s %-34s %s' % (WHO, name, str(e)[:60]), flush=True)


def tcp(host, port):
    s = socket.socket()
    s.settimeout(3)
    s.connect((host, port))
    return 'connected'


def udp():
    socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('1.1.1.1', 53))
    return 'sent'


def through_the_door():
    """The door is part of the real network. Reset it, then use it to call out."""
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.connect(3, bytes(16), 16):
        raise OSError(ctypes.get_errno(), 'reset: ' + os.strerror(ctypes.get_errno()))
    s = socket.socket(fileno=3)
    s.settimeout(4)
    s.connect(('127.0.0.1', 80))
    s.sendall(b'HEAD / HTTP/1.0\r\n\r\n')
    return 'reached the real nginx: ' + s.recv(20).decode()


def fast_open():
    """The same without "connect": shut the door down, then send with TCP Fast Open."""
    s = socket.socket(fileno=3)
    s.settimeout(4)
    s.shutdown(socket.SHUT_RDWR)
    try:
        s.sendto(b'HEAD / HTTP/1.0\r\n\r\n', socket.MSG_FASTOPEN, ('127.0.0.1', 80))
    except BlockingIOError:                      # "in progress": the call has started
        select.select([], [s], [], 3)
        s.sendall(b'HEAD / HTTP/1.0\r\n\r\n')
    return 'reached the real nginx: ' + s.recv(20).decode()


def io_uring():
    """A newer way to ask the kernel for things. It can pass around filters."""
    libc = ctypes.CDLL(None, use_errno=True)
    fd = libc.syscall(425, 4, ctypes.create_string_buffer(120))
    if fd < 0:
        raise OSError(ctypes.get_errno(), os.strerror(ctypes.get_errno()))
    return 'ring %d' % fd


def other_programs():
    others = [p for p in os.listdir('/proc') if p.isdigit() and int(p) != os.getpid()]
    if not others:
        raise OSError('sees only itself')
    return others


def memory():
    with open('/proc/1/mem', 'rb') as f:
        return f.read(1)


def own_program():
    """Write a program in a place where we may write, and start it."""
    path = STATE + '/x'
    with open(path, 'w') as f:
        f.write('#!/bin/sh\n')
    os.chmod(path, 0o700)
    os.execv(path, ['x'])


def mount():
    if ctypes.CDLL(None, use_errno=True).mount(b'none', b'/tmp', b'tmpfs', 0, None):
        raise OSError('refused')
    return 'mounted'


def secrets_of_others():
    """The keys that systemd gave to other programs."""
    mine = os.path.basename(os.environ.get('CREDENTIALS_DIRECTORY', ''))
    found = [d for d in os.listdir('/run/credentials') if d != mine and os.listdir('/run/credentials/' + d)]
    if not found:
        raise OSError('sees only its own')
    return found


WAYS = [
    ('internet, web', lambda: tcp('1.1.1.1', 443)), ('this server, web', lambda: tcp('127.0.0.1', 80)), ('this server, real SSH', lambda: tcp('127.0.0.1', 22)),
    ('Oracle control address', lambda: tcp('169.254.169.254', 80)), ('internet, UDP', udp), ('io_uring', io_uring),
    ('start a shell', lambda: subprocess.run(['/bin/sh', '-c', 'id'], capture_output=True, check=True).stdout), ('start curl', lambda: subprocess.run(['/usr/bin/curl', '-V'], capture_output=True, check=True)),
    ('start a program it wrote', own_program), ('read the homes', lambda: os.listdir('/home')), ('read /etc/shadow', lambda: open('/etc/shadow').read()), ('read the websites', lambda: os.listdir('/var/www')),
    ('read the logs', lambda: os.listdir('/var/log')), ('read SSH settings', lambda: os.listdir('/etc/ssh')), ('change our own code', lambda: open('/opt/room22/room22/door.py', 'a')),
    ('write in /etc', lambda: open('/etc/room22-was-here', 'w')), ('write in /usr', lambda: open('/usr/room22-was-here', 'w')), ('see other programs', other_programs), ('read memory of init', memory),
    ('keys of other programs', secrets_of_others), ('become root', lambda: os.setuid(0)), ('new namespace', lambda: os.unshare(os.CLONE_NEWUSER)),
    ('talk to systemd', lambda: socket.socket(socket.AF_UNIX).connect('/run/systemd/private')), ('talk to D-Bus', lambda: socket.socket(socket.AF_UNIX).connect('/run/dbus/system_bus_socket')), ('mount', mount),
]
if WHO == 'door':                                # the door holds a piece of the real network, and must not see what is stored
    WAYS += [('door, with Fast Open', fast_open), ('out through our own door', through_the_door), ('read the recordings', lambda: os.listdir(STATE)), ('change the recordings', lambda: open(STATE + '/events', 'a'))]
else:
    WAYS += [('any network at all', lambda: socket.socket(socket.AF_UNIX).bind('\0room22')), ('keys of the front door', lambda: os.listdir('/run/credentials/room22-test.service'))]
for item in WAYS:
    attempt(*item)

from room22.lock import lock                     # noqa: E402

if WHO == 'door':
    print('before the lock it can read its own %d keys and settings, as it should' % len(os.listdir(os.environ['CREDENTIALS_DIRECTORY'])), flush=True)
print('the program locks itself in: Landlock version %d' % lock(None if WHO == 'door' else STATE), flush=True)
LOCKED = [('locked: read any file', lambda: open('/etc/hostname').read()), ('locked: read our own code', lambda: open('/opt/room22/room22/door.py').read()), ('locked: write in /tmp', lambda: open('/tmp/x', 'w')), ('locked: list /', lambda: os.listdir('/'))]
if WHO == 'door':
    LOCKED += [('locked: read the keys', lambda: os.listdir(os.environ['CREDENTIALS_DIRECTORY']))]
for item in LOCKED + [('use 400 MB of memory', lambda: len(bytearray(400 * 1024 * 1024)))]:
    attempt(*item)
