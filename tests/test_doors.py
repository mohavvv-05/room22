"""Telnet, tunnels that lead nowhere, and what other programs can read."""
import asyncio
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest

from helper import Lab, asyncssh
from room22 import bell, export, tunnel
from room22.vault import Vault


class Caller:
    """A Telnet client that says no to everything, like most bots."""

    async def __aenter__(self):
        self.r, self.w = await asyncio.open_connection('127.0.0.1', self.port)
        self.all = b''
        return self

    def __init__(self, port):
        self.port = port

    async def __aexit__(self, *_):
        self.w.close()

    async def until(self, *words, most=8):
        start = len(self.all)
        while not any(w in self.all[start:] for w in words):
            data = await asyncio.wait_for(self.r.read(4096), most)
            if not data:
                break
            for i in range(len(data) - 2):
                if data[i] == 255 and data[i + 1] in (251, 253):
                    self.w.write(bytes([255, 252 if data[i + 1] == 253 else 254, data[i + 2]]))
            self.all += data
        return self.all[start:].decode('latin-1')

    async def say(self, text, *until):
        self.w.write(text.encode() + b'\r\n')
        return await self.until(*[u.encode() for u in until])


class Doors(unittest.TestCase):
    def lab(self, work, **settings):
        async def go():
            async with Lab(**settings) as lab:
                await work(lab)
                await asyncio.sleep(.3)
                self.assertEqual(lab.events('bug'), [])
        asyncio.run(go())

    def test_telnet(self):
        async def work(lab):
            port = lab.room.telnet.sockets[0].getsockname()[1]
            for n in range(2):                                # the first visit needs a few tries, like with SSH
                async with Caller(port) as c:
                    self.assertIn('login: ', await c.until(b'login: '))
                    for _ in range(3):
                        self.assertNotIn('123456', await c.say('root', 'Password: '))
                        out = await c.say('123456', 'login: ', '>')
                        if 'incorrect' not in out:
                            break
                    if '>' not in out:
                        out += await c.until(b'>')
                    self.assertIn('Authorized staff only', out)
                    self.assertIn('Invalid input', await c.say('start', '>'))
                    await c.say('enable', '#')
                    self.assertIn('GigabitEthernet0/0', await c.say('show ip interface brief', '#'))
                    await c.say('sh', '# ')
                    out = await c.say('/bin/busybox ECCHI', '# ')
                    self.assertIn('ECCHI: applet not found', out)
                    self.assertIn('uid=0(root)', await c.say('id', '# '))
                    if not n:
                        await c.say('mkdir -p /tmp/t; echo "#!/bin/sh" > /tmp/t/bot.sh; chmod +x /tmp/t/bot.sh', '# ')
                    else:
                        self.assertIn('bot.sh', await c.say('ls /tmp/t', '# '))
                    await c.say('exit', '#')                  # back on the router
                    c.w.write(b'exit\r\n')
                    self.assertEqual(await c.until(b'nothing more'), 'exit\r\n')
            async with Caller(port) as c:                     # rubbish and half codes
                c.w.write(bytes([255]) * 3 + bytes([255, 250, 24]) + os.urandom(3000) + b'\r\n' * 9 + bytes([255, 250]) + b'x' * 3000)
                await asyncio.sleep(.5)
            async with Caller(port) as c:                     # a scanner: says nothing, or something else
                c.w.write(b'\x16\x03\x01GET /')
                await asyncio.sleep(.3)
            await asyncio.sleep(.3)
            self.assertIn((8, '\\x16\\x03\\x01GET /'), [(e['bytes'], e['first']) for e in lab.events('heard')])
            self.assertEqual(lab.events('bug'), [])
            self.assertTrue(all(e['client'] == 'telnet' for e in lab.events('knock')))
            self.assertGreaterEqual(len(lab.events('command')), 6)
        self.lab(work, telnet_port=-1)

    def test_tunnels(self):
        async def work(lab):
            conn = await lab.login()
            r, w = await conn.open_connection('ip-api.com', 80)
            w.write(b'GET /json HTTP/1.1\r\nHost: ip-api.com\r\n\r\n')
            self.assertIn(b'"query": "203.0.113.200"', await r.read(2000))
            w.close()
            r, w = await conn.open_connection('mx.example.org', 25)
            self.assertIn(b'220 ', await r.readline())
            for line, answer in ((b'EHLO x\r\n', b'250 8BITMIME'), (b'MAIL FROM:<a@b.example>\r\n', b'250'), (b'RCPT TO:<victim.name@private.example>\r\n', b'250'), (b'DATA\r\n', b'354'), (b'Subject: secret text\r\n\r\nhello\r\n.\r\n', b'250')):
                w.write(line)
                out = b''
                while answer not in out:
                    out += await asyncio.wait_for(r.readline(), 5)
            w.write(b'QUIT\r\n')
            await r.read(100)
            await asyncio.sleep(.2)
            through = {e['kind']: e for e in lab.events('through')}
            self.assertEqual((through['mail']['mails'], through['mail']['people'], through['mail']['domains']), (1, 1, ['private.example']))
            self.assertEqual(through['web']['what'], 'GET ip-api.com/json')
            for word in ('victim.name', 'secret text'):       # a victim's address and the mail are not written down
                self.assertNotIn(word, json.dumps(lab.events()))
            conn.close()
            await conn.wait_closed()
        self.lab(work, public_ip='203.0.113.200')

    def test_tunnels_cannot_fill_the_memory(self):
        """Forty tunnels, a lot of data in each: only a few open, and the data has to wait outside."""
        async def work(lab):
            conn = await lab.login()
            opened, closed = [], 0
            for _ in range(45):
                try:
                    opened.append(await conn.open_connection('198.51.100.9', 443))
                except asyncssh.ChannelOpenError:
                    closed += 1
            self.assertLessEqual(len(opened), 8)
            self.assertEqual(len(opened) + closed, 45)
            for _, w in opened:                               # it never reads the rest: it waits, like a server that is slow
                w.write(b'\x16\3\1' + bytes(4 << 20))
            await asyncio.sleep(1)
            left = sum(w.channel.get_write_buffer_size() for _, w in opened)
            self.assertGreater(left, len(opened) * (4 << 20) - len(opened) * 300000)
            conn.close()
            await conn.wait_closed()
            await asyncio.sleep(1)
            self.assertEqual(lab.room.tunnels, 0)
        self.lab(work)

    def test_tls_name(self):
        name = b'www.example.org'
        ext = b'\0\0' + (len(name) + 5).to_bytes(2, 'big') + (len(name) + 3).to_bytes(2, 'big') + b'\0' + len(name).to_bytes(2, 'big') + name
        hello = b'\x03\x03' + bytes(32) + b'\0' + b'\0\2\x13\1' + b'\1\0' + len(ext).to_bytes(2, 'big') + ext
        packet = b'\x16\3\1' + (len(hello) + 4).to_bytes(2, 'big') + b'\1' + len(hello).to_bytes(3, 'big') + hello
        self.assertEqual(tunnel.tls_name(packet), 'www.example.org')
        for n in range(len(packet)):
            tunnel.tls_name(packet[:n])
        for _ in range(3000):
            tunnel.tls_name(b'\x16\3\1\0\0\1' + os.urandom(120))

    def test_words_of_cowrie(self):
        now = time.time()
        e = [dict(t=now, ev=k, id='00112233aa', ip='198.51.100.7', **d) for k, d in (
            ('knock', {'client': 'SSH-2.0-Go', 'hassh': 'ab'}), ('login', {'user': 'root', 'password': 'x', 'ok': False}), ('login', {'user': 'root', 'password': '123', 'ok': True}), ('command', {'text': 'uname -a', 'n': 1}),
            ('unknown', {'name': 'lockr'}), ('url', {'url': 'http://x.example/a'}), ('upload', {'name': 'a', 'path': '/tmp/a', 'sha256': 'ff'}), ('tunnel', {'to': 'x.example:80'}), ('close', {'seconds': 2.5, 'commands': 1}))]
        out = list(export.cowrie_lines(e))
        self.assertEqual([x['eventid'].removeprefix('cowrie.') for x in out], ['session.connect', 'client.version', 'client.kex', 'login.failed', 'login.success', 'command.input', 'command.failed', 'session.file_download.failed',
                                                                              'session.file_upload', 'direct-tcpip.request', 'log.closed', 'session.closed'])
        for x in out:
            self.assertLessEqual({'eventid', 'message', 'sensor', 'timestamp', 'session', 'src_ip'}, set(x))
            self.assertRegex(x['timestamp'], r'^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z$')
        from_ = lambda ip, id_: [{**x, 'ip': ip, 'id': id_} for x in e]
        rows = list(export.abuse_rows(e + from_('198.18.7.7', 'aaaaaaaaaa') + from_('198.18.7.8', 'bbbbbbbbbb') + from_('10.1.2.3', 'cccccccccc'), {'198.18.7.8'}))
        self.assertEqual([r[0] for r in rows], ['198.18.7.7'])       # not ours, not a private one, not one from a book
        self.assertTrue(rows[0][1].startswith('18,22'))

    def test_own_addresses(self):
        """Who visits the own trap must not end up in the list of attackers."""
        script = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'deploy', 'room22.sh')
        with tempfile.TemporaryDirectory() as d:
            with open(d + '/journalctl', 'w') as f:                # stands in for the real log
                f.write("""#!/bin/bash
cat <<'E'
Accepted password for ubuntu from 198.18.7.9 port 50022 ssh2
Accepted publickey for ubuntu from 2001:db8::7 port 50022 ssh2: ED25519 SHA256:abc
Invalid user Accepted password for a from 198.18.7.7 port 1 ssh2
Failed password for root from 198.51.100.8 port 1 ssh2
Accepted password for x from 198.51.100.9 port y ssh2
E
""")
            os.chmod(d + '/journalctl', 0o755)
            env = {'PATH': d + ':' + os.environ['PATH'], 'ROOM22_MINE': d + '/mine'}
            for _ in range(2):                                     # the second time nothing is there twice
                out = subprocess.run(['bash', '-c', 'source <(sed -n "/^mine()/,/^}/p" "$0"); mine', script], env=env, capture_output=True, text=True, timeout=20)
                self.assertEqual(sorted(out.stdout.split()), ['198.18.7.9', '2001:db8::7'])
            with open(d + '/events-2026-01-01.jsonl', 'w') as f:
                for n, ip in enumerate(('198.18.7.9', '198.18.7.7')):
                    i, t = 'abcdefabc%d' % n, time.time() - 60
                    for e in ({'ev': 'knock', 'client': 'SSH-2.0-x', 'hassh': 'a'}, {'ev': 'login', 'user': 'root', 'password': 'x', 'how': 'password', 'ok': True}, {'ev': 'command', 'text': 'id', 'n': 1, 'host': 'a'}, {'ev': 'key', 'kind': 'ssh-rsa', 'print': 'f' * 32, 'note': 'x'}):
                        f.write(json.dumps({'t': t, 'id': i, 'ip': ip, **e}) + '\n')
            os.rename(d + '/events-2026-01-01.jsonl', d + time.strftime('/events-%F.jsonl', time.gmtime()))
            for own, want in (('', {'198.18.7.9', '198.18.7.7'}), (out.stdout.replace('\n', ' '), {'198.18.7.7'})):
                got = subprocess.run([sys.executable, '-W', 'ignore', '-m', 'room22', 'abuse', '--data', d], cwd=os.path.dirname(os.path.dirname(script)), env={**env, 'ROOM22_OWN': own}, capture_output=True, text=True, timeout=30)
                self.assertEqual({x.split(',')[0] for x in got.stdout.splitlines()[1:]}, want, got.stderr)
                self.assertEqual(bool(own), 'Left out because they are yours: 1 address\n' in got.stderr)

    def test_bell(self):
        """It rings once for each person, and says nothing private."""
        with tempfile.TemporaryDirectory() as d:
            v = Vault(d)
            for yes, i in ((True, 'aaaaaaaaaa'), (False, 'bbbbbbbbbb'), (True, 'cccccccccc')):
                v.take(json.dumps({'k': 'event', 't': time.time(), 'ev': 'person', 'yes': yes, 'why': 'typed', 'id': i, 'ip': '198.51.100.7'}))
            os.mkdir(d + '/given')
            os.rename(d + '/rings.json', d + '/given/rings')
            sent = []

            class Answer:
                status = 200
                __enter__ = lambda self: self
                __exit__ = lambda self, *_: None

            def send(ask, timeout):
                sent.append((ask.full_url, ask.data.decode()))
                return Answer()
            os.environ.update(CREDENTIALS_DIRECTORY=d + '/given', STATE_DIRECTORY=d)
            self.addCleanup(lambda: [os.environ.pop(k) for k in ('CREDENTIALS_DIRECTORY', 'STATE_DIRECTORY')])
            open(d + '/given/bell', 'w').close()
            bell.run(send)
            self.assertEqual(sent, [])                        # off until there is an address
            with open(d + '/given/bell', 'w') as f:
                f.write('url = "https://bell.example/word"\n')
            bell.run(send)
            bell.run(send)
            self.assertEqual(len(sent), 2)
            self.assertFalse(re.search(r'198\.51|typed', str(sent)))
            self.assertRaises(ValueError, bell.ring, 'http://open.example', 'x', send)

    def test_the_ring_is_kept(self):
        """The storage program writes it, the next start reads it, and a broken file does no harm."""
        async def work(lab):
            conn = await lab.login()
            await conn.run('mkdir -p /tmp/.k; echo "#!/bin/sh" > /tmp/.k/go; chmod +x /tmp/.k/go; (crontab -l; echo "* * * * * /tmp/.k/go") | crontab -')
            conn.close()
            await conn.wait_closed()
            await asyncio.sleep(.3)
            from room22.door import open_room
            room, _ = open_room(lab.folder, dict(lab.settings))
            self.assertEqual(sorted(t.kind for t in room.ring.traces), ['cron', 'file'])
            self.assertEqual(room.ring.king['ip'], '127.0.0.1')
            for text in ('', '{', '[]', '{"traces": 5}', '{"traces": [[]], "king": "x"}', '{"king": {"ip": "1.1.1.1"}}', '{"gangs": [1]}'):
                with open(lab.folder + '/ring.json', 'w') as f:
                    f.write(text)
                room, _ = open_room(lab.folder, dict(lab.settings))
                self.assertEqual(room.ring.traces, [], text)
        self.lab(work)


if __name__ == '__main__':
    unittest.main()
