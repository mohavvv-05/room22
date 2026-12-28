"""Tunnels that lead nowhere.

Many attackers do not want this server. They want to go through it, to send
spam or to attack somebody else from our address. A real server would say
yes, so we say yes too. But at the other end of the tunnel is only this
file. It answers like a website or a mail server, and writes down where they
wanted to go. Nothing ever leaves this machine.
"""
import asyncio
import json
import re

WAIT, MOST, LONGEST = 20, 16384, 60          # seconds for one answer, bytes, seconds for one tunnel
WEB = re.compile(rb'(GET|POST|HEAD|PUT|OPTIONS|CONNECT|DELETE|PATCH) (\S{1,500}) HTTP/1\.[01]\r?\n')
PAGE = '<!doctype html><html><head><title>Welcome</title></head><body><h1>It works!</h1></body></html>\n'


def tls_name(data):
    """The name of the website in the first packet of a TLS connection."""
    try:
        if data[0] != 22 or data[5] != 1:
            return None
        at = 43 + 1 + data[43]
        at += 2 + int.from_bytes(data[at:at + 2], 'big')
        at += 1 + data[at] + 2
        while at + 4 <= len(data):
            kind, n = int.from_bytes(data[at:at + 2], 'big'), int.from_bytes(data[at + 2:at + 4], 'big')
            if kind == 0:
                return re.sub(r'[^\w.-]', '', data[at + 9:at + 4 + n].decode('ascii', 'replace'))[:120]
            at += 4 + n
    except IndexError:
        pass
    return None


def web_answer(data, host, ours):
    """Many ask a website for "my address" first, to test the tunnel."""
    m = WEB.match(data)
    asked = (re.search(rb'(?im)^host:\s*([^\r\n]{1,120})', data) or [b'', host.encode('ascii', 'replace')])[1].decode('ascii', 'replace')
    path, kind, body = m[2].decode('ascii', 'replace'), 'text/html; charset=UTF-8', PAGE
    if re.search(r'ip-?api|ipinfo|httpbin|ipify|ifconfig|icanhazip|checkip|myip|whatismyip', asked + path, re.I):
        many = re.search(r'json|ipinfo|httpbin|ip-api', asked + path, re.I)
        body, kind = (json.dumps({'status': 'success', 'ip': ours, 'query': ours, 'origin': ours}), 'application/json') if many else (ours + '\n', 'text/plain')
    head = 'HTTP/1.1 200 OK\r\nServer: nginx\r\nContent-Type: %s\r\nContent-Length: %d\r\nConnection: keep-alive\r\n\r\n' % (kind, len(body))
    return (head + ('' if m[1] == b'HEAD' else body)).encode(), '%s %s%s' % (m[1].decode(), asked, path if path[:1] == '/' else ' ' + path)


class Mail:
    """A mail server that takes every mail and throws it away. We count, we do not read."""

    def __init__(self, name):
        self.name, self.left, self.data, self.sent, self.to, self.size, self.far = name, b'', False, 0, 0, 0, set()

    def answer(self, data):
        self.left = (self.left + data)[-MOST:]
        self.size += len(data)
        out = b''
        while b'\n' in self.left:
            line, _, self.left = self.left.partition(b'\n')
            line = line.rstrip(b'\r')
            if self.data:
                if line == b'.':
                    self.data, self.sent = False, self.sent + 1
                    out += b'250 2.0.0 Ok: queued as 4F1kQz%04X\r\n' % (self.sent * 7919 % 65536)
                continue
            word = line[:4].upper()
            if word in (b'EHLO', b'HELO'):
                out += b'250-%s\r\n250-PIPELINING\r\n250-SIZE 52428800\r\n250 8BITMIME\r\n' % self.name if word == b'EHLO' else b'250 %s\r\n' % self.name
            elif word == b'DATA':
                self.data = True
                out += b'354 End data with <CR><LF>.<CR><LF>\r\n'
            elif word == b'QUIT':
                return out + b'221 2.0.0 Bye\r\n', True
            elif word == b'RCPT':
                self.to += 1
                domain = re.search(rb'@([\w.-]{3,80})>', line)
                if domain and len(self.far) < 10:
                    self.far.add(domain[1].decode())
                out += b'250 2.1.5 Ok\r\n'
            else:
                out += b'250 2.1.0 Ok\r\n'
        return out, False


async def nowhere(visit, host, port, reader, writer, ours='192.0.2.1'):
    """The other end of a tunnel."""
    mail = Mail(re.sub(r'[^\w.-]', '', host)[:80].encode() or b'mail') if port in (25, 465, 587, 2525) else None
    kind, what, size = '', '', 0
    try:
        async with asyncio.timeout(LONGEST):
            if mail:
                writer.write(b'220 %s ESMTP Postfix\r\n' % mail.name)
            while size < 4 * MOST:
                data = await asyncio.wait_for(reader.read(MOST), WAIT)
                if not data:
                    break
                size += len(data)
                if mail:
                    kind = 'mail'
                    answer, end = mail.answer(data)
                    writer.write(answer)
                    if end:
                        break
                elif WEB.match(data):
                    kind = 'web'
                    answer, line = web_answer(data, host, ours)
                    what = what or line[:300]
                    await asyncio.sleep(.12)
                    writer.write(answer)
                elif tls_name(data) is not None or data[:1] == b'\x16':
                    kind, what = 'tls', tls_name(data) or ''
                    for _ in range(16):                      # a certificate we do not have: the line stays silent
                        if reader.channel.is_closing():
                            break
                        await asyncio.sleep(.5)
                    break
                elif data[:4] == b'SSH-':
                    kind, what = 'ssh', data[:60].split(b'\n')[0].decode('ascii', 'replace').strip()
                    writer.write(b'SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10\r\n')
                else:
                    kind, what = kind or 'other', what or data[:24].hex()
    except (TimeoutError, OSError, ValueError):
        pass
    except Exception as e:                                   # the visitor closed everything in between
        if type(e).__module__.split('.')[0] != 'asyncssh':
            visit.event('bug', what='tunnel: %s: %s' % (type(e).__name__, str(e)[:120]))
    finally:
        if size:
            visit.event('through', to='%s:%s' % (host[:200], port), kind=kind, what=what, size=size, **({'mails': mail.sent, 'people': mail.to, 'domains': sorted(mail.far)} if mail else {}))
        try:
            writer.close()
        except Exception:                                    # noqa: BLE001  (it was closed already)
            pass
