"""Attacks on the door: broken greetings, floods, slow clients, and a
comparison with the real OpenSSH that is installed on this machine."""
import asyncio
import getpass
import os
import socket
import subprocess
import tempfile
import unittest

from helper import Lab, asyncssh


async def talk(port, data=b'', wait=4.0):
    r, w = await asyncio.open_connection('127.0.0.1', port)
    w.write(data)
    got = b''
    try:
        while True:
            more = await asyncio.wait_for(r.read(65536), wait)
            if not more:
                got += b'<closed>'
                break
            got += more
    except asyncio.TimeoutError:
        pass
    except ConnectionError:
        got += b'<reset>'
    w.close()
    return got


def offers(raw):
    """The lists inside the first packet after the greeting."""
    packet = raw.split(b'\r\n', 1)[1]
    i, out = 5 + 17, []
    for _ in range(10):
        n = int.from_bytes(packet[i:i + 4], 'big')
        out.append(packet[i + 4:i + 4 + n].decode())
        i += 4 + n
    return out


class Attacks(unittest.IsolatedAsyncioTestCase):
    async def test_broken_greetings_and_floods(self):
        async with Lab(max_visits=40) as lab:
            for data in (b'GET / HTTP/1.1\r\nHost: x\r\n\r\n', b'\x16\x03\x01\x02\x00\x01', os.urandom(4000), b'SSH-2.0-x\r\n' + os.urandom(4000), b'SSH-2.0-' + b'A' * 9000, b'\n' * 3000,
                         b'SSH-2.0-x\r\n\xff\xff\xff\xff\x00', b'SSH-2.0-\xff\xfe\r\n', b'SSH-2.0-x\r\n' + b'\x00\x00\x00\x0c\x0a\x14' + bytes(10)):
                await talk(lab.port, data, .3)
            await asyncio.gather(*(talk(lab.port, b'', .5) for _ in range(150)))          # more than may enter
            await asyncio.sleep(.2)
            self.assertEqual((lab.room.inside, lab.room.per_ip), (0, {}))
            c = await lab.login()                                                        # and it still works
            self.assertEqual((await c.run('whoami')).stdout, 'root\n')
            c.close()
            self.assertEqual(lab.events('bug'), [])

    async def test_one_address_cannot_fill_the_room(self):
        async with Lab(max_per_ip=5) as lab:
            open_ = [await asyncio.open_connection('127.0.0.1', lab.port) for _ in range(12)]
            await asyncio.sleep(.3)
            self.assertEqual(lab.room.inside, 5)
            for _, w in open_:
                w.close()

    async def test_many_keys(self):
        """Refused keys count like wrong passwords: after six the door says goodbye."""
        async with Lab() as lab:
            keys = [asyncssh.generate_private_key('ssh-ed25519') for _ in range(9)]
            with self.assertRaises(asyncssh.Error):
                await lab.connect(password=None, client_keys=keys)
            await asyncio.sleep(.2)
            self.assertEqual([e['ok'] for e in lab.events('login')], [False] * 6)

    async def test_strange_clients(self):
        async with Lab(idle=2, longest=6, idle_person=2, longest_person=6) as lab:
            c = await lab.login()
            silent = c.create_process('yes; yes; yes; yes')                              # never reads the answer
            big = c.run('cat > /tmp/big; wc -c /tmp/big', input='A' * 3_000_000)
            many = [c.run('echo %d' % i) for i in range(60)]                             # more sessions than allowed
            odd = [c.run('echo \x00\x07\u202e', check=False), c.run('x' * 200_000, check=False), c.run('sleep 1; echo slept')]
            done = await asyncio.wait_for(asyncio.gather(silent, big, *many, *odd, return_exceptions=True), 25)
            self.assertEqual(sum(getattr(d, 'stdout', '') == 'echo %d' % 0 for d in done), 0)
            self.assertEqual(lab.events('bug'), [])
            c2 = None
            for _ in range(3):
                try:
                    c2 = c2 or await lab.connect()
                except (asyncssh.Error, OSError):
                    pass
            p = await c2.create_process(term_type='x' * 500, term_size=(99999, 0, 0, 0))
            await asyncio.wait_for(p.stdout.read(), 8)                                   # idle: we close first
            c.close()
            c2.close()

    async def test_no_way_out(self):
        real = []                                            # a real server on this machine: nobody may ever arrive there
        server = await asyncio.start_server(lambda r, w: real.append(1), '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        async with Lab() as lab:
            c = await lab.login()
            for host in ('127.0.0.1', 'localhost', '::1', '0.0.0.0', socket.gethostname()):
                r, w = await c.open_connection(host, port)   # a tunnel opens, but it leads nowhere (tunnel.py)
                w.write(b'GET / HTTP/1.1\r\nHost: a\r\n\r\n')
                self.assertIn(b'It works!', await asyncio.wait_for(r.read(999), 5))
                w.close()
            self.assertEqual(real, [])
            self.assertEqual(len(lab.events('tunnel')), 5)
            with self.assertRaises(asyncssh.ChannelOpenError):
                await c.open_unix_connection('/run/systemd/private')
            for attempt in (c.forward_remote_port('', 0, '127.0.0.1', 80), c.forward_remote_path('/tmp/room22.sock', '/tmp/x')):
                with self.assertRaises(asyncssh.ChannelListenError):
                    await attempt
            self.assertFalse(os.path.exists('/tmp/room22.sock'))
            self.assertEqual(len(lab.events('tunnel')), 8)
            c.close()
        server.close()
        async with Lab(tunnels=False) as lab:
            c = await lab.login()
            with self.assertRaises(asyncssh.ChannelOpenError):
                await c.open_connection('127.0.0.1', port)
            c.close()

    @unittest.skipUnless(os.path.exists('/usr/sbin/sshd'), 'no OpenSSH here')
    async def test_same_manners_as_openssh(self):
        with tempfile.TemporaryDirectory() as tmp:
            subprocess.run(['ssh-keygen', '-q', '-t', 'ed25519', '-N', '', '-f', tmp + '/k'], check=True)
            with open(tmp + '/c', 'w') as f:
                f.write('ListenAddress 127.0.0.1\nPort 22992\nHostKey %s/k\nPidFile none\nUsePAM no\nPerSourcePenalties no\nAllowUsers %s\n' % (tmp, getpass.getuser()))
            real = subprocess.Popen(['/usr/sbin/sshd', '-D', '-e', '-f', tmp + '/c'], stderr=subprocess.DEVNULL)
            try:
                await asyncio.sleep(1)
                async with Lab() as lab:
                    for name, data in {'web browser': b'GET / HTTP/1.0\r\n\r\n', 'old version': b'SSH-1.5-old\r\n', 'nothing': b'',
                                       'empty line': b'\r\n', 'hello': b'hello\n', 'bad packet': b'SSH-2.0-x\r\n' + b'\xff' * 64}.items():
                        a, b = await talk(22992, data), await talk(lab.port, data)
                        a, b = (x.split(b'\r\n', 1)[1] if b'\r\n' in x else x for x in (a, b))
                        if name == 'bad packet':                                         # after our own offer, only the end matters
                            a, b = a[-8:], b[-8:]
                        if name == 'nothing':
                            self.assertEqual((a[:0], b.endswith(b'>')), (b'', a.endswith(b'>')), name)
                            continue
                        with self.subTest(name):
                            self.assertEqual(a.replace(b'<reset>', b'<closed>'), b.replace(b'<reset>', b'<closed>'))
                    lists = offers(await talk(lab.port, b'SSH-2.0-x\r\n'))
                    self.assertNotIn('ext-info-s', lists[0])
                    self.assertEqual(lists[1], 'rsa-sha2-512,rsa-sha2-256,ssh-rsa,ecdsa-sha2-nistp256,ssh-ed25519')
                    self.assertEqual(lists[6], 'none,zlib@openssh.com')
                    print('\nkex', lists[0], '\nenc', lists[2], '\nmac', lists[4])
            finally:
                real.terminate()
                real.wait()


if __name__ == '__main__':
    unittest.main()
