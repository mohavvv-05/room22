"""Attackers share one server: what one leaves, the next can find and remove."""
import asyncio
import json
import time
import unittest

from helper import COMPANY, Lab, say
from room22.disk import Guest
from room22.ring import MOST, MOST_EACH, Ring
from room22.shell import Shell
from room22.vault import BIGGEST_RING

A, B, C = '198.51.100.7', '203.0.113.9', '192.0.2.44'
KEY_A = 'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDattackerAattackerAattackerAattackerA first@home'
KEY_B = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIattackerBattackerBattackerB second@home'
MINER = "printf '\\x7fELF\\x02\\x01\\x01\\0\\0\\0\\0\\0\\0\\0\\0\\0\\x02\\0\\x3e\\0SECRETBYTES' > /tmp/.a/xmrig; chmod 755 /tmp/.a/xmrig"


class Arena:
    """Attackers without SSH, on one shared server."""

    def __init__(self, role='files'):
        self.role, self.guests, self.planted, self.log = role, {}, {}, []
        self.ring = Ring(COMPANY.seed, self.guests, self.planted)

    def enter(self, ip, user='root', tty=False):
        guest = self.guests.setdefault(ip, Guest(COMPANY, ip, self.ring))
        guest.visit = ('%010x' % (len(self.log) + int(ip.split('.')[-1]) * 4096))[-10:]
        guest.note = lambda kind, /, **data: self.log.append((ip, kind, data))
        w = COMPANY.machine(self.role)
        sh = Shell(w, guest.layer(w), user, guest.note, tty, (ip, 40022), guest)
        sh.width = 200
        return sh

    def do(self, sh, line):
        out = say(sh, line)
        self.ring.sync(sh.layer.guest)
        return out

    def bye(self, sh):
        self.ring.count(sh.layer.guest)
        self.ring.belt(sh.layer.guest, True)

    def said(self, kind):
        return [(ip, d) for ip, k, d in self.log if k == kind]


class Ringside(unittest.TestCase):
    def test_a_fight(self):
        """One leaves a miner, a key and a user. The next one throws all of it out."""
        ring = Arena()
        a = ring.enter(A)
        ring.do(a, 'mkdir -p /tmp/.a; ' + MINER + '; /tmp/.a/xmrig -o pool.example.com:3333 -u WALLET123 &')
        ring.do(a, "mkdir -p ~/.ssh; echo '%s' >> ~/.ssh/authorized_keys; useradd -m sysd" % KEY_A)
        ring.bye(a)
        self.assertEqual(ring.ring.king['ip'], A)
        b = ring.enter(B)
        ps = say(b, 'ps aux | grep -v grep | grep xmrig')
        self.assertIn('/tmp/.a/xmrig', ps)
        for word in ('WALLET123', 'pool.example', '3333'):   # never what somebody typed
            self.assertNotIn(word, ps)
        self.assertIn('xmrig', say(b, 'ls -la /tmp/.a; find / -name "xmrig"; ls -l /tmp/.a/xmrig'))
        self.assertNotIn('SECRETBYTES', say(b, 'cat /tmp/.a/xmrig; strings /tmp/.a/xmrig; md5sum /tmp/.a/xmrig'))
        keys = say(b, 'cat ~/.ssh/authorized_keys')
        self.assertIn('first@home', keys)
        self.assertNotIn('attackerA', keys)
        self.assertIn('sysd:x:', say(b, 'cat /etc/passwd'))
        self.assertGreater(float(say(b, 'cat /proc/loadavg').split()[0]), COMPANY.machine('files').busy + 1)
        ring.do(b, 'pkill -9 xmrig; rm -rf /tmp/.a ~/.ssh; mkdir ~/.ssh; echo "%s" > ~/.ssh/authorized_keys; userdel sysd' % KEY_B)
        ring.bye(b)
        self.assertEqual(ring.ring.king['ip'], B)
        self.assertEqual(ring.ring.king['over'], A)
        fight = ring.ring.fights[-1]
        self.assertEqual((fight['by'], fight['of'], fight['belt'], sorted(fight['what'])), (B, A, True, ['file', 'key', 'program', 'user']))
        # The first one comes back: nothing is left, and the key of the second is there.
        a = ring.enter(A)
        self.assertEqual(say(a, 'ps aux | grep -v grep | grep -c xmrig; ls /tmp/.a 2>&1; grep -c sysd /etc/passwd'), "0\nls: cannot access '/tmp/.a': No such file or directory\n0\n")
        keys = say(a, 'cat ~/.ssh/authorized_keys')
        self.assertIn('second@home', keys)
        self.assertNotIn('first@home', keys)

    def test_cron_brings_it_back(self):
        ring = Arena()
        a = ring.enter(A)
        ring.do(a, 'mkdir -p /tmp/.a; %s; /tmp/.a/xmrig & echo "*/5 * * * * /tmp/.a/xmrig --secret-words" | crontab -' % MINER)
        b = ring.enter(B)
        self.assertEqual(say(b, 'crontab -l'), '*/5 * * * * /tmp/.a/xmrig >/dev/null 2>&1\n')
        pid = say(b, 'pgrep xmrig').strip()
        ring.do(b, 'kill -9 ' + pid)
        self.assertEqual(say(b, 'pgrep xmrig'), '')
        ring.ring.view('files').programs[0].down = time.time() - 1            # a minute later
        self.assertNotIn(say(b, 'pgrep xmrig').strip(), ('', pid))
        self.assertEqual(ring.ring.king['ip'], A)
        ring.do(b, 'crontab -r; pkill xmrig')
        self.assertEqual(say(b, 'pgrep xmrig; crontab -l 2>&1'), 'no crontab for root\n')
        self.assertEqual([d['what'] for _, d in ring.said('threw')], ['cron', 'program'])
        self.assertEqual(say(ring.enter(A), 'pgrep xmrig; crontab -l 2>&1'), 'no crontab for root\n')

    def test_one_gang(self):
        """The same key from two addresses: they only clean up after themselves."""
        ring = Arena()
        line = "cd ~ && rm -rf .ssh && mkdir .ssh && echo '%s' >> .ssh/authorized_keys" % KEY_A
        for ip in (A, B, C):
            sh = ring.enter(ip)
            ring.do(sh, line)
            ring.bye(sh)
        self.assertEqual(ring.ring.king['ip'], C)
        self.assertEqual(ring.said('won'), [])
        self.assertEqual(list(ring.ring.fights), [])
        other = ring.enter('198.51.100.200')
        ring.do(other, line.replace(KEY_A, KEY_B))
        ring.bye(other)
        self.assertEqual(len(ring.ring.fights), 1)

    def test_only_touching_is_no_win(self):
        ring = Arena()
        a = ring.enter(A)
        ring.do(a, 'mkdir -p /tmp/.a; %s; /tmp/.a/xmrig &' % MINER)
        ring.bye(a)
        b = ring.enter(B)
        ring.do(b, 'ls /tmp/.a; cat /tmp/.a/xmrig; chmod 700 /tmp/.a/xmrig; crontab -r; rm -f /tmp/nothing; pkill nothing')
        ring.bye(b)
        self.assertEqual((ring.said('threw'), len(ring.ring.fights), ring.ring.king['ip']), ([], 0, A))
        ring.do(b, 'rm -rf /tmp/.a')                          # the file is away, the program still runs
        ring.bye(b)
        self.assertEqual(ring.ring.king['ip'], A)
        self.assertIn('xmrig', say(b, 'ps aux'))

    def test_after_a_restart(self):
        """The ring survives a restart, and nothing in the file is trusted."""
        ring = Arena()
        a = ring.enter(A)
        ring.do(a, "mkdir -p /tmp/.a ~/.ssh; %s; /tmp/.a/xmrig & echo '%s' >> ~/.ssh/authorized_keys" % (MINER, KEY_A))
        ring.bye(a)
        state = json.loads(json.dumps(ring.ring.state()))
        self.assertNotIn('AAAAB3', json.dumps(state))
        new = Arena()
        new.ring.load(state)
        self.assertEqual(new.ring.king['ip'], A)
        self.assertTrue(new.ring.opens(KEY_A.split()[1], 'root'))
        self.assertFalse(new.ring.opens(KEY_B.split()[1], 'root'))
        a = new.enter(A)                                      # the owner finds their own things
        self.assertIn('xmrig', new.do(a, 'ps aux; ls /tmp/.a'))
        self.assertEqual(len(new.ring.traces), 3)
        b = new.enter(B)
        new.do(b, 'pkill xmrig; rm -rf /tmp/.a ~/.ssh')
        new.bye(b)
        self.assertEqual((new.ring.traces, new.ring.king), ([], None))
        evil = {'traces': [{'role': 'files', 'kind': 'cron', 'ip': A, 'when': '* * * * * root evil', 'path': '/etc/crontab', 'name': 'x'},
                           {'role': 'files', 'kind': 'program', 'ip': A, 'path': '/tmp/$(id)\n', 'name': 'a\nb;c', 'cpu': 'x', 'pid': -5, 'user': '\x1b[2J', 'since': 9e99},
                           {'role': 'files', 'kind': 'key', 'ip': '../../x', 'look': 'ssh-rsa'}, {'kind': 'nothing'}], 'king': {'ip': 'x'}, 'fights': [{'by': 1}], 'gangs': {'x': 1}}
        bad = Arena()
        bad.ring.load(evil)
        self.assertEqual(len(bad.ring.traces), 1)
        t = bad.ring.traces[0]
        self.assertRegex(t.path + t.name + t.user, r'^[\w./+-]+$')
        self.assertLessEqual(t.since, time.time())
        say(bad.enter(B), 'ps aux; ls -laR /tmp; top -bn1')

    def test_full(self):
        """Nobody can fill the ring, alone or together."""
        ring = Arena()
        a = ring.enter(A)
        ring.do(a, 'mkdir /tmp/x; cd /tmp/x; for i in $(seq 1 90); do printf "#!/bin/sh\\n" > f$i; chmod +x f$i; done')
        self.assertLessEqual(len(ring.ring.traces), MOST_EACH)
        for i in range(30):
            sh = ring.enter('198.18.0.%d' % i)
            ring.do(sh, 'cd /tmp; for i in 1 2 3 4; do echo "#!/bin/sh" > n%d-$i; chmod +x n%d-$i; done' % (i, i))
        self.assertLessEqual(len(ring.ring.traces), MOST)
        self.assertGreater(len({t.ip for t in ring.ring.traces}), 12)
        self.assertLess(len(json.dumps(ring.ring.state())), BIGGEST_RING / 2)

    def test_over_ssh(self):
        """Two real connections at the same moment: one kills the shell of the other."""
        async def go():
            async with Lab(max_per_ip=100) as lab:
                a = await lab.login('root', '123456', ip='127.0.0.2')
                b = await lab.login('root', '123456', ip='127.0.0.3')
                pa = await a.create_process(term_type='xterm')
                await asyncio.sleep(.3)
                pa.stdin.write('mkdir -p /tmp/.q; echo "#!/bin/sh" > /tmp/.q/run.sh; chmod +x /tmp/.q/run.sh\n')
                await asyncio.sleep(.5)
                out = (await b.run('who; ls /tmp/.q; ps aux | grep "sshd: root@pts/2"')).stdout
                self.assertIn('pts/2', out)
                self.assertIn('run.sh', out)
                self.assertNotIn('127.0.0.2', out)
                await b.run('pkill -9 -f pts/2')
                await asyncio.wait_for(a.wait_closed(), 5)
                b.close()
                await b.wait_closed()
                await asyncio.sleep(.3)
                self.assertEqual(lab.events('threw')[0]['what'], 'session')
                self.assertEqual([e['why'] for e in lab.events('close') if e['ip'] == '127.0.0.2' and e['commands']], ['thrown out by another attacker'])
                self.assertEqual(lab.events('bug'), [])
        asyncio.run(go())


if __name__ == '__main__':
    unittest.main()
