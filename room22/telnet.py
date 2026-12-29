"""A second door: Telnet, port 23.

Telnet is older than SSH and sends everything open and readable. Nobody
should use it, but many cameras, routers and other small devices still do,
and a whole class of attackers looks only for that. Behind this door is the
same room: the same machine, the same shell, the same ring.

This file makes a Telnet connection look like an SSH one to room.py, so the
rest of the code does not have to know the difference.
"""
import asyncio
import re

import asyncssh

from .record import Visit
from .room import enter

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO, AHEAD, TYPE, SIZE, SPEED, XDISPLAY, ENVIRON = 1, 3, 24, 31, 32, 35, 39
# What the telnetd of Ubuntu asks for, in this order.
HELLO = bytes([IAC, DO, TYPE, IAC, DO, SPEED, IAC, DO, XDISPLAY, IAC, DO, ENVIRON])
LONGEST = 256                        # letters of a name or a password
SHOWN = 200                          # bytes we write down of somebody who never got in
WAIT = 60                            # seconds for the login, like telnetd


class Channel:
    """The part of an SSH channel that room.py uses."""

    def __init__(self, line):
        self.line = line

    def get_connection(self):
        return self.line


class Line:
    """One Telnet connection: takes the control codes out of what comes in."""
    term_type, command, subsystem = 'ansi', None, None

    def __init__(self, reader, writer):
        self.reader, self.writer = reader, writer
        self.stdin = self.stdout = self.stderr = self
        self.channel = Channel(self)
        self.known, self.term_size, self.half = {'peername': writer.get_extra_info('peername')}, (80, 24, 0, 0), b''
        self.ready, self.gone, self.resized, self.said = b'', False, None, set()
        self.heard, self.first = 0, b''              # how much they sent, and how it began

    # --- like asyncssh ----------------------------------------------------
    def get_extra_info(self, name, default=None):
        return self.known.get(name, default)

    def abort(self):
        self.gone = True
        self.writer.transport.abort()

    def exit(self, code):
        self.writer.close()

    def write(self, data):
        if not self.gone:
            self.writer.write(data.replace(b'\xff', b'\xff\xff'))

    async def drain(self):
        await self.writer.drain()

    async def read(self, n=32768):
        """Keys, without the control codes. b'' when they are gone."""
        while not self.ready:
            if self.resized:
                size, self.resized = self.resized, None
                raise asyncssh.TerminalSizeChanged(*size, 0, 0)
            try:
                data = await self.reader.read(4096)
            except ConnectionError:
                data = b''
            if not data:
                return b''
            self.heard += len(data)
            if len(self.first) < SHOWN:
                self.first = (self.first + data)[:SHOWN]
            self.ready = self.keys(self.half + data)
        out, self.ready = self.ready[:n], self.ready[n:]
        return out

    # --- the control codes --------------------------------------------------
    def keys(self, data):
        out, i, self.half = bytearray(), 0, b''
        while i < len(data):
            c = data[i]
            if c != IAC:
                if c == 13:                                  # Enter comes as CR LF or CR NUL
                    if data[i + 1:i + 2] in (b'\n', b'\0'):
                        i += 1
                    out.append(13)
                elif c:
                    out.append(c)
                i += 1
                continue
            what = data[i + 1] if i + 1 < len(data) else None
            if what == IAC:
                out.append(IAC)
                i += 2
            elif what == SB:
                end = data.find(bytes([IAC, SE]), i)
                if end < 0:
                    if len(data) - i < 512:                  # the rest comes with the next piece
                        self.half = data[i:]
                    break
                self.told(data[i + 2:end])
                i = end + 2
            elif what is None or what >= WILL and i + 2 >= len(data):
                self.half = data[i:]
                break
            elif what >= WILL:
                self.answer(what, data[i + 2])
                i += 3
            else:
                if what == 244:                              # "interrupt": Ctrl+C
                    out.append(3)
                i += 2
        return bytes(out)

    def answer(self, what, option):
        if (what, option) in self.said or len(self.said) > 40:
            return                                           # never the same twice: two programs could answer each other for ever
        self.said.add((what, option))
        if what == WILL and option == TYPE:
            self.writer.write(bytes([IAC, SB, TYPE, 1, IAC, SE]))
        elif what == WILL and option not in (SIZE, SPEED, XDISPLAY, ENVIRON, AHEAD):
            self.writer.write(bytes([IAC, DONT, option]))
        elif what == DO and option not in (ECHO, AHEAD):
            self.writer.write(bytes([IAC, WONT, option]))

    def told(self, data):
        if data[:2] == bytes([TYPE, 0]):
            self.term_type = re.sub(r'[^\w.+-]', '', data[2:34].decode('ascii', 'replace')).lower() or 'ansi'
        elif data[:1] == bytes([SIZE]) and len(data) == 5:
            size = int.from_bytes(data[1:3], 'big'), int.from_bytes(data[3:5], 'big')
            if self.known.get('visit') and self.known['visit'].user:
                self.resized = size
            self.term_size = (*size, 0, 0)

    async def ask(self, words, hidden=False):
        """One line of the login. None when they are gone."""
        self.write(words)
        out = bytearray()
        while True:
            data = await self.read()
            if not data:
                return None
            for i, c in enumerate(data):
                if c in (13, 10):
                    self.ready = data[i + 1:] + self.ready
                    self.write(b'\r\n')
                    return out.decode('utf-8', 'replace')
                if c in (8, 127):
                    if out:
                        out.pop()
                        self.write(b'' if hidden else b'\b \b')
                elif c == 4:
                    return None
                elif c >= 32 and len(out) < LONGEST:
                    out.append(c)
                    self.write(b'' if hidden else bytes([c]))


async def login(room, line, visit):
    """"login:" and "Password:", three times, like the login program of Ubuntu."""
    s, host = room.front.system, room.front.host
    line.write(('%s\r\n' % (s.pretty if s.name == 'Ubuntu' else 'Debian GNU/Linux 11')).encode())
    for n in range(3):
        user = await line.ask(b'%s login: ' % host.encode())
        if user == '':
            continue
        password = await line.ask(b'Password: ', True) if user is not None else None
        if password is None:
            return False
        no = room.why_not(visit.ip, user, password)
        good = not no
        visit.tries += 1
        visit.event('login', user=user[:64], password=password[:128], ok=good, by='telnet', **({'no': no} if no else {}))
        room.passed_on(visit, user, password)
        room.remember_login(visit.ip, user, 'password', good)
        if good:
            visit.user, visit.password = user[:64], password[:128]
            return True
        await asyncio.sleep(2.2)
        line.write(b'\r\nLogin incorrect\r\n')
    return False


async def visitor(room, reader, writer):
    """Somebody comes in through this door."""
    line = Line(reader, writer)
    ip = (line.known['peername'] or ('?', 0))[0].replace('::ffff:', '')
    if room.is_full(ip):
        line.abort()
        return
    room.inside += 1
    room.per_ip[ip] = room.per_ip.get(ip, 0) + 1
    visit = line.known['visit'] = Visit(room.line, ip, room.set['public_ip'])
    visit.client = 'telnet'
    alarm = asyncio.get_running_loop().call_later(room.set['longest_person'] + 60, line.abort)
    why = ''
    try:
        visit.event('knock', client='telnet', hassh=None)
        writer.write(HELLO)
        writer.write(bytes([IAC, WILL, AHEAD, IAC, DO, SIZE, IAC, WILL, ECHO]))
        if await asyncio.wait_for(login(room, line, visit), WAIT):
            await enter(room, line)
    except (TimeoutError, ConnectionError, asyncssh.TerminalSizeChanged):
        pass
    except Exception as e:                                   # our own mistake: write it down, stay up
        why = type(e).__name__
        visit.event('bug', what='telnet: %s: %s' % (why, str(e)[:200]))
    finally:
        alarm.cancel()
        room.inside -= 1
        room.per_ip[ip] -= 1
        if room.per_ip[ip] <= 0:
            del room.per_ip[ip]
        if not visit.user:                                   # a scanner, or somebody our door did not understand
            visit.event('heard', bytes=line.heard, first=''.join(chr(c) if 32 <= c < 127 else '\\x%02x' % c for c in line.first))
        visit.finish(why)
        writer.close()


async def serve(room, sock):
    return await asyncio.start_server(lambda r, w: visitor(room, r, w), sock=sock, limit=65536)
