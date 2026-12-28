"""A whole visit through the real SSH door, for each invented bot."""
import asyncio
import glob
import json
import unittest

from bots import BOTS, script
from helper import Lab, asyncssh


class Visits(unittest.IsolatedAsyncioTestCase):
    async def test_all_bots(self):
        async with Lab() as lab:
            (await lab.login()).close()
            doors = await asyncio.gather(*(lab.connect() for _ in BOTS))     # all inside before one changes the password

            async def bot(name, n):
                c = doors[n]
                out = [(await c.run(line, check=False)) for line in script(name, n)]
                c.close()
                await c.wait_closed()
                return name, out
            done = dict(await asyncio.gather(*(bot(name, i) for i, name in enumerate(BOTS))))
            await asyncio.sleep(.3)
            self.assertEqual(lab.events('bug'), [])
            self.assertEqual(lab.events('limit'), [])
            self.assertIn('x86_64', done['scout'][0].stdout)
            self.assertIn('kdevtmpfsi', done['miner'][0].stdout)
            self.assertIn('DB_PASS', done['thief'][3].stdout)
            self.assertIn('applet not found', done['busy'][0].stderr)
            self.assertIn('uid=0(root)', done['hidden'][0].stdout)
            self.assertIn('*/5 * * * *', done['cron'][1].stdout)
            self.assertEqual(len(lab.events('rival')), 1)
            self.assertIn('/opt/borealine/.env', {e['path'] for e in lab.events('bait')})
            self.assertEqual(len(lab.events('key')), 1)
            casts = glob.glob(lab.folder + '/casts/*/*.cast')
            self.assertEqual(len(casts), len(BOTS))
            for path in casts:
                with open(path, encoding='utf-8') as f:
                    for line in f:
                        json.loads(line)

            from room22 import story
            from room22.families import families, visits
            found = families(visits(story.events(lab.folder)))
            self.assertTrue(8 <= len(found) <= len(BOTS), [f['name'] for f in found])

    async def test_planted_key_opens_the_door(self):
        """The bot comes back with the key it left, like a real attacker."""
        async with Lab() as lab:
            key = asyncssh.generate_private_key('ssh-ed25519')
            text = key.export_public_key('openssh').decode().strip()
            with self.assertRaises(asyncssh.PermissionDenied):
                await lab.connect(password=None, client_keys=[key])
            c = await lab.login()
            await c.run('mkdir -p ~/.ssh; echo "%s" >> ~/.ssh/authorized_keys' % text)
            c.close()
            c = await lab.connect(password=None, client_keys=[key])
            self.assertIn(text, (await c.run('cat ~/.ssh/authorized_keys')).stdout)
            c.close()

    async def test_key_left_by_sftp(self):
        """The same, but the key comes as a file."""
        async with Lab() as lab:
            key = asyncssh.generate_private_key('ssh-ed25519')
            c = await lab.login()
            async with c.start_sftp_client() as sftp:
                await sftp.makedirs('/root/.ssh', exist_ok=True)
                async with sftp.open('/root/.ssh/authorized_keys', 'a') as f:
                    await f.write(key.export_public_key('openssh').decode())
            c.close()
            c = await lab.connect(password=None, client_keys=[key])
            self.assertEqual((await c.run('id -u')).stdout, '0\n')
            c.close()
            self.assertEqual(len(lab.events('key')), 1)

    async def test_strange_password_never_works(self):
        """Attackers test for traps with a random password."""
        async with Lab() as lab:
            async def attempt(pw):
                with self.assertRaises(asyncssh.PermissionDenied):
                    await lab.connect(password=pw)
            await asyncio.gather(*(attempt(p) for p in ('kR7!vQz#Lw9-uXe2Tn', 'h8Gf5DsJkLm3Vb', '')))

    async def test_one_password_per_user(self):
        """Two passwords that both work would show that this is a trap."""
        async with Lab() as lab:
            c = await lab.login(password='admin123')
            await c.run('echo "root:NewSecret77"|chpasswd')
            c.close()
            for wrong in ('admin123', 'admin1234'):
                with self.assertRaises(asyncssh.PermissionDenied):
                    await lab.connect(password=wrong)
            (await lab.connect(password='NewSecret77')).close()

    async def test_visitors_see_their_own_address(self):
        """A bot knows its address. If "w" shows another one, this is a trap."""
        async with Lab() as lab:
            c = await lab.login()
            me = c.get_extra_info('sockname')
            out = {l: (await c.run(l)).stdout for l in ('echo $SSH_CLIENT', 'echo $SSH_CONNECTION', 'w', 'who', 'netstat -an', 'ps aux')}
            self.assertEqual(out['echo $SSH_CLIENT'], '%s %d 22\n' % me[:2])
            self.assertTrue(out['echo $SSH_CONNECTION'].startswith('%s %d ' % me[:2]))
            self.assertIn('%s:%d' % me[:2], out['netstat -an'])
            self.assertIn('0 users', out['w'])               # a single command is not a login on screen
            self.assertEqual(out['who'], '')
            self.assertIn('@notty', out['ps aux'])
            async with c.create_process(term_type='xterm') as p:
                p.stdin.write('w\nwho\nlast -5\nexit\n')
                text = await asyncio.wait_for(p.stdout.read(), 15)
            self.assertIn('1 user,', text)
            self.assertGreaterEqual(text.count(me[0]), 3)
            c.close()

    async def test_keyboard(self):
        async with Lab() as lab:
            c = await lab.login()
            async with c.create_process(term_type='xterm', term_size=(100, 30)) as p:
                p.stdin.write('cd /srv/files\nfor i in 1 2\ndo echo n$i\ndone\ncat <<E\nhello $USER\nE\npasswd\nabc\nabc\nexit\n')
                text = await asyncio.wait_for(p.stdout.read(), 15)
            for piece in ('Welcome to Ubuntu', '/srv/files# ', 'n1\r\nn2', 'hello root', 'updated successfully', 'logout'):
                self.assertIn(piece.replace('\r\n', '\n'), text.replace('\r\n', '\n'))
            c.close()


if __name__ == '__main__':
    unittest.main()
