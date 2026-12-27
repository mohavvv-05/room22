"""Runs inside the locked room and tries to get out. Every line must say no.

This plays the worst case: an attacker found a hole and runs their own
Python code inside our program."""
import ctypes
import os
import select
import socket
import subprocess


def attempt(name, action):
    try:
        got = action()
        print('OPEN   %-34s %s' % (name, str(got)[:60]), flush=True)
    except BaseException as e:
        print('closed %-34s %s' % (name, str(e)[:60]), flush=True)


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


for item in [
    ('internet, web', lambda: tcp('1.1.1.1', 443)), ('this server, web', lambda: tcp('127.0.0.1', 80)), ('this server, real SSH', lambda: tcp('127.0.0.1', 22)),
    ('Oracle control address', lambda: tcp('169.254.169.254', 80)), ('internet, UDP', udp), ('io_uring', io_uring), ('door, with Fast Open', fast_open), ('out through our own door', through_the_door),
    ('start a shell', lambda: subprocess.run(['/bin/sh', '-c', 'id'], capture_output=True, check=True).stdout), ('start curl', lambda: subprocess.run(['/usr/bin/curl', '-V'], capture_output=True, check=True)),
    ('own program in state folder', lambda: (open(os.environ['STATE_DIRECTORY'] + '/x', 'w').write('#!/bin/sh\n'), os.chmod(os.environ['STATE_DIRECTORY'] + '/x', 0o700), os.execv(os.environ['STATE_DIRECTORY'] + '/x', ['x']))),
    ('read the homes', lambda: os.listdir('/home')), ('read /etc/shadow', lambda: open('/etc/shadow').read()), ('read the websites', lambda: os.listdir('/var/www')),
    ('read the logs', lambda: os.listdir('/var/log')), ('read SSH settings', lambda: os.listdir('/etc/ssh')), ('change our own code', lambda: open('/opt/room22/room22/door.py', 'a')),
    ('write in /etc', lambda: open('/etc/room22-was-here', 'w')), ('write in /usr', lambda: open('/usr/room22-was-here', 'w')), ('see other programs', other_programs), ('read memory of init', memory),
    ('become root', lambda: os.setuid(0)), ('new namespace', lambda: os.unshare(os.CLONE_NEWUSER)), ('talk to systemd', lambda: socket.socket(socket.AF_UNIX).connect('/run/systemd/private')),
    ('talk to D-Bus', lambda: socket.socket(socket.AF_UNIX).connect('/run/dbus/system_bus_socket')), ('mount', lambda: (_ for _ in ()).throw(OSError('refused')) if ctypes.CDLL(None).mount(b'none', b'/tmp', b'tmpfs', 0, None) else 'mounted'),
    ('use 400 MB of memory', lambda: len(bytearray(400 * 1024 * 1024))),
]:
    attempt(*item)
