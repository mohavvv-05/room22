"""A patient person at the keyboard: every key, every program and every
machine must behave like the real thing."""
import asyncio
import unittest

from helper import Lab, Person, asyncssh, plain

UP, DOWN, RIGHT, LEFT = '\x1b[A', '\x1b[B', '\x1b[C', '\x1b[D'


class People(unittest.IsolatedAsyncioTestCase):
    async def test_line_editor(self):
        """What is on the screen after each key is the same as with bash."""
        async with Lab() as lab:
            async with Person(await lab.login(), width=60) as me:
                end = '~# '
                for keys, line in (('echo one', 'echo one'), ('\x7f\x7f\x7ftwo', 'echo two'), (LEFT * 3 + 'x', 'echo xtwo'), ('\x01#', '#echo xtwo'), ('\x05!', '#echo xtwo!'), ('\x15', ''), ('\x19', '#echo xtwo!'),
                                   ('\x17', '#echo '), ('\x15ls /et\t', 'ls /etc/'), ('ngi\t', 'ls /etc/nginx/'), ('\x15systemc\tst\x01\x04', 'ystemctl st'), ('\x15', 'ystemctl st'), ('\x05\x15', '')):
                    await me.type(keys)
                    self.assertEqual(me.screen.line()[1].split(end, 1)[1] if end in me.screen.line()[1] else '', line.rstrip(), repr(keys))
                self.assertIn('uid=0', await me.type('id\n'))
                await me.type('echo first\n', 'echo second\n')
                for keys, line in ((UP, 'echo second'), (UP, 'echo first'), (DOWN, 'echo second'), (DOWN, '')):
                    await me.type(keys)
                    self.assertEqual(me.screen.line()[1].split(end[:-1], 1)[1].strip(), line)
                await me.type('\x12fir')
                self.assertIn("(reverse-i-search)`fir': echo first", me.screen.line()[1])
                self.assertIn('\nfirst', plain(await me.type('\n')))
                long = 'echo ' + 'abcdefghij' * 12                                      # three rows on this small screen
                await me.type(long)
                rows = me.screen.lines()[me.screen.y - 2:me.screen.y + 1]
                self.assertTrue(''.join(rows).endswith(long), rows)
                await me.type('\x01', 'X', '\x05', '\x7f')
                rows = me.screen.lines()[me.screen.y - 2:me.screen.y + 1]
                self.assertTrue(''.join(rows).endswith('X' + long[:-1]), rows)
                self.assertIn('^C', await me.type('\x03'))
                self.assertEqual(plain(await me.type('echo !!\n')).count('echo'), 4)                 # typed, shown again in full, and the answer
                self.assertIn('for i in 1 2; do echo n$i; done', plain(await me.type('for i in 1 2\n', 'do echo n$i\n', 'done\n', 'history | tail -2\n')))
            await asyncio.sleep(.2)
            who = lab.events('person')
            self.assertEqual([e['yes'] for e in who], [True], who)
            self.assertEqual(lab.events('bug'), [])

    async def test_programs_that_use_the_whole_screen(self):
        async with Lab() as lab:
            async with Person(await lab.login()) as me:
                await me.type('nano /tmp/note\n')
                self.assertIn('GNU nano 4.8', me.screen.lines()[0])
                await me.type('first line\nsecond', UP, '\x05 end')
                self.assertEqual(me.screen.lines()[2:4] if me.screen.lines()[2].startswith('first') else me.screen.lines()[1:3], ['first line end', 'second'])
                await me.type('\x18', 'y', '\n')
                self.assertTrue(me.screen.line()[1].endswith('~#'), me.screen.text())            # the old screen is back
                self.assertIn('first line end\nsecond\n', plain(await me.type('cat /tmp/note\n')))
                await me.type('vi /tmp/note\n', 'jdd', 'ggOtop\x1b', ':wq\n')
                self.assertIn('top\nfirst line end\n', plain(await me.type('cat /tmp/note\n')))
                await me.type('top\n')
                self.assertRegex(me.screen.lines()[0], r'^top - \d\d:\d\d:\d\d up \d+ days')
                self.assertIn('kdevtmpfsi', me.screen.text())
                await me.type('q')
                await me.type('less /etc/passwd\n', '/greta\n' if 'greta' in lab.room.co.people else '/deploy\n', 'G')
                self.assertIn('(END)', me.screen.text())
                await me.type('q')
                self.assertTrue(me.screen.line()[1].endswith('~#'))
                self.assertIn('^C', await me.type('sleep 60\n', '\x03'))
                self.assertIn('^C', await me.type('tail -f /var/log/syslog\n', '\x03'))
                self.assertIn('42', await me.type('python3\n', 'print(6*7)\n'))
                await me.type('exit()\n')
                self.assertIn('packets transmitted', plain(await me.type('ping db-01\n', '\x03')))
                self.assertIn('updated successfully', await me.type('passwd\n', 'New-Pass-1\n', 'New-Pass-1\n'))
            self.assertNotIn('New-Pass-1', me.all)                                               # a password is never shown
            self.assertEqual(lab.events('bug'), [])
            (await lab.connect(password='New-Pass-1')).close()

    async def test_the_way_through_the_company(self):
        """Bait on one machine opens the next one, and we see the whole way."""
        async with Lab() as lab:
            async with Person(await lab.login(ip='127.0.0.2'), width=160) as me:
                build, db = lab.room.co.facts['build']['host'], lab.room.co.facts['db']['host']
                self.assertIn('Ubuntu 22.04', await me.type('ssh deploy@%s\n' % build, until='~\\$ $'))
                self.assertIn('freight-api', await me.type('docker ps\n'))
                self.assertIn('DATABASE_URL', await me.type('docker exec -it freight-api-1 sh\n', 'cat .env\n'))
                word = lab.room.co.secret('portal', '127.0.0.2')
                self.assertIn('mysql://portal:%s@' % word, me.all)
                await me.type('exit\n')
                self.assertIn('Rocky Linux', await me.type('ssh deploy@corp-01\n', until=']\\$ $') + await me.type('cat /etc/os-release\n'))
                self.assertIn('Connection to corp-01 closed.', await me.type('exit\n'))
                self.assertIn('Connection to %s closed.' % build, await me.type('exit\n'))
                self.assertIn('Debian GNU/Linux', await me.type('ssh root@%s\n' % db, until='~# $'))
                self.assertIn('MariaDB [freight]>', await me.type('mysql\n', 'use freight\n'))
                self.assertIn('rows in set', await me.type('select * from trucks limit 3;\n'))
                self.assertIn('Bye', await me.type('exit\n'))
                self.assertIn('Connection to %s closed by remote host' % db, await me.type('reboot\n'))
                await me.type('ssh nobody@web-01\n', until='fingerprint.*\\? $')
                await me.type('yes\n', until='password: $')
                self.assertIn('Permission denied', await me.type('wrong-one\n', until='denied'))
            self.assertEqual([e['to'] for e in lab.events('move')], [build, 'freight-api-1', 'corp-01', db])
            self.assertEqual({e.get('on') for e in lab.events('command')}, {None, build, 'freight-api-1', 'corp-01', db})
            self.assertEqual(lab.events('bug'), [])

    async def test_a_password_tells_who_passed_it_on(self):
        async with Lab() as lab:
            a = await lab.login(ip='127.0.0.2')
            text = (await a.run('cat /root/.bash_history')).stdout
            word = lab.room.co.secret('db', '127.0.0.2')
            self.assertIn(word, text)
            b = await lab.login(ip='127.0.0.3')
            self.assertNotIn(word, (await b.run('cat /root/.bash_history')).stdout)              # everybody reads another one
            self.assertEqual(lab.events('shared'), [])
            c = await lab.connect('backup', word, ip='127.0.0.4')                                # a third address knows it
            self.assertEqual((await c.run('whoami')).stdout, 'backup\n')
            self.assertEqual([(e['ip'], e['first'], e['what']) for e in lab.events('shared')], [('127.0.0.4', '127.0.0.2', 'db')])
            for x in (a, b, c):
                x.close()

    async def test_restart(self):
        async with Lab() as lab:
            async with Person(await lab.login()) as me:
                await me.type('touch /root/mine\n', 'reboot\n')
                for _ in range(8):
                    if not me.ended:
                        await me.wait()
                self.assertTrue(me.ended)
            with self.assertRaises((asyncssh.Error, OSError)):
                await lab.connect()                                                              # it is starting: no answer
            guest = lab.room.guests['127.0.0.1']
            guest.layers['files'].boot -= 21
            c = await lab.connect()
            out = (await c.run('uptime; ls /root; ps aux | grep -c [k]devtmpfsi')).stdout
            self.assertIn('0 min', out)
            self.assertIn('mine', out)
            self.assertTrue(out.endswith('0\n'), out)                                            # the miner did not start again
            await asyncio.sleep(.6)
            self.assertIn('restarted the machine', [e['why'] for e in lab.events('close')])
            c.close()

    async def test_programs_are_noticed(self):
        """A program that sends whole lines is not a person, and gets less time."""
        async with Lab() as lab:
            c = await lab.login()
            p = await c.create_process(term_type='xterm')
            for line in ('uname -a\n', 'id\n', 'nproc\n', 'sleep 3000\n'):
                p.stdin.write(line)
                await asyncio.sleep(.15)
            p.stdin.write('exit\n')
            await asyncio.wait_for(p.stdout.read(), 40)                                          # 12 seconds, not 3000
            c.close()
            await asyncio.sleep(.2)
            self.assertEqual([e['yes'] for e in lab.events('person')], [False])

    async def test_the_administrator_comes_home(self):
        from room22 import room
        before, room.OWNER_AFTER = room.OWNER_AFTER, (0, 3)
        try:
            async with Lab() as lab:
                async with Person(await lab.login()) as me:
                    text = await me.type('id\n', 'ls\n', 'uname -a\n', 'w\n')
                    self.assertIn('Broadcast message from', me.all)
                    self.assertIn('2 users', text)
                    self.assertIn('pts/1', text)
                    who = lab.events('owner')[0]['who']
                    self.assertNotIn(who, plain(await me.type('pkill -KILL -u %s\n' % who, 'who\n')).split('who\n')[-1])
        finally:
            room.OWNER_AFTER = before


if __name__ == '__main__':
    unittest.main()
