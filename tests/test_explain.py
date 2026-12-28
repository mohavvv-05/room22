"""Does Room 22 explain a command in the right way? And do "cd", "pwdx", "ps"
and "top" answer like the real ones? All of it comes from real visits."""
import base64
import gzip
import unittest

import helper
from room22.explain import KEYS, explain
from room22.system import clock, clock_top

GZIP = base64.b64encode(gzip.compress(b'#!/bin/sh\n# a long comment, so the packed text is long enough to be found\ncd /tmp/.kit; ./scan -p 22 -b 172.16.0.0/12 -f up.txt\n')).decode()
WORDS = [                                                                # command, what it must say, what it must not say
    ('history', 'before', 'history'),
    ('cat ~/.bash_history | tail -50', 'before', 'history'),
    ('history -c; rm -f ~/.bash_history', 'history', 'before'),
    ('ln -sf /dev/null /root/.bash_history', 'history', 'before'),
    ('pwdx 9125', 'where', None),
    ('ls -l /proc/9125/exe', 'where', None),
    ('wc -l kdevtmpfsi', 'rival', 'miner'),
    ('ps aux | grep xmrig', 'miner', 'rival'),
    ('echo "ssh-rsa AAAA x" >> ~/.ssh/authorized_keys', 'key', None),
    ('chattr -ia .ssh/authorized_keys', 'lock', 'key'),
    ('getent passwd root', None, 'passwd'),
    ("echo 'root:x'|chpasswd", 'passwd', None),
    ("echo 'bob ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/bob", 'rights', 'sudo'),
    ('sudo -l', 'sudo', 'rights'),
    ('mv /tmp/x /etc/ssh/sshrc', 'profile', None),
    ("printf '%s\\n' 'root' > /tmp/up.txt", 'note', None),
    ('./scan -p 22 192.168.0.0/16', 'spread', None),
    ('echo "IyEvYmluL2Jhc2gKY2QgL3RtcApjaG1vZCAreCBydW4KLi9ydW4gLXAgMjIgLWIgMTkyLjE2OC4wLjAvMTYKcm0gLXJmIC90bXAvLngK" | base64 --decode | bash', 'unpack', None),
    ('echo "IyEvYmluL2Jhc2gKY2QgL3RtcApjaG1vZCAreCBydW4KLi9ydW4gLXAgMjIgLWIgMTkyLjE2OC4wLjAvMTYKcm0gLXJmIC90bXAvLngK" | base64 --decode | bash', 'spread', None),
    ('A' * 5000, None, 'unpack'),
    ('echo %s | base64 -d | gunzip | sh' % GZIP, 'spread', None),
    ('x=%s' % GZIP, 'unpack', None),
]


class Explain(unittest.TestCase):
    def test_sentences(self):
        for command, yes, no in WORDS:
            with self.subTest(command=command[:70]):
                said = [KEYS[x[3]] for x in explain(command, 9)]
                if yes:
                    self.assertIn(yes, said)
                if no:
                    self.assertNotIn(no, said)

    def test_cd(self):
        for role, line, answer in [
                ('files', 'cd -- /tmp && pwd', '/tmp\n'),
                ('files', 'X=$(CDPATH= cd -- "$(dirname -- /etc/passwd)" && pwd); echo $X', '/etc\n'),
                ('files', 'cd -P /tmp; cd -L -- /usr/lib; pwd; cd -P; pwd', '/usr/lib\n/root\n'),
                ('files', 'cd /tmp; cd /usr; cd -; pwd', '/tmp\n/tmp\n'),
                ('files', 'cd -x /tmp; echo $?', 'bash: cd: -x: invalid option\ncd: usage: cd [-L|[-P [-e]] [-@]] [dir]\n2\n'),
                ('files', 'cd /tmp /usr; echo $?', 'bash: cd: too many arguments\n1\n'),
                ('files', "sh -c 'cd /usr /tmp; pwd; cd -x; cd /nope; nosuch; /nope'", "/usr\nsh: 1: cd: Illegal option -x\nsh: 1: cd: can't cd to /nope\nsh: 1: nosuch: not found\nsh: 1: /nope: not found\n"),
                ('corp', "sh -c 'cd /nope'", 'sh: cd: /nope: No such file or directory\n')]:
            with self.subTest(line=line):
                self.assertEqual(helper.say(helper.sit(role), line), answer)

    def test_pwdx(self):
        sh = helper.sit('files')
        bait = helper.say(sh, 'pgrep kdevtmpfsi').strip()
        self.assertEqual(helper.say(sh, 'pwdx ' + bait), bait + ': /tmp/.x\n')
        self.assertEqual(helper.say(sh, 'readlink /proc/%s/cwd' % bait), '/tmp/.x\n')
        self.assertEqual(helper.say(sh, 'cd /etc; pwdx $$ | cut -d" " -f2; pwdx /proc/1 999999; echo $?'), '/etc\n/proc/1: /\n999999: No such process\n1\n')
        self.assertEqual(helper.say(sh, 'pwdx abc; echo $?'), 'pwdx: invalid process id: abc\n1\n')
        self.assertIn('pwdx [options] pid...', helper.say(sh, 'pwdx'))
        self.assertEqual(helper.say(helper.sit('files', user='deploy'), 'pwdx 1'), '1: Permission denied\n')

    def test_ps_and_top(self):
        old, new = '    PID TTY      STAT   TIME COMMAND', '    PID TTY          TIME CMD'
        users = 'USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND'
        sh = helper.sit('files', tty=True)
        for line, head, everybody in [('ps -x', old, False), ('ps x', old, False), ('ps -xf', old, False), ('ps -ax', old, True), ('ps -ux', users, False), ('ps aux', users, True),
                                      ('ps -aux', users, True), ('ps -A', new, True), ('ps -e', new, True), ('ps -ef', None, True), ('ps axo pid,comm', None, True), ('ps xo pid,comm', None, False)]:
            with self.subTest(line=line):
                out = helper.say(sh, line)
                self.assertEqual(out.split('\n')[0].rstrip(), head or out.split('\n')[0].rstrip())
                self.assertEqual('kdevtmpfsi' in out, everybody)           # it belongs to www-data, we are root
        self.assertRegex(helper.say(helper.sit('files'), 'ps -e | grep kdevtmpfsi'), r'^ *\d+ \? {8}\d+-\d\d:\d\d:\d\d kdevtmpfsi\n$')
        out = helper.say(sh, 'top -bn1').split('\n')
        head = next(x for x in out if 'TIME+' in x)
        row = next(x for x in out if 'kdevtmpfsi' in x)
        self.assertEqual(row.index('kdevtmpfsi'), head.index('COMMAND'))
        self.assertEqual([clock_top(t, 5) for t in (0, 214, 60000, 6000000, 87000000)], ['0:00.05', '3:34.05', '1000:00', '100000:00', '24166,40'])
        self.assertEqual([clock(t) for t in (214, 86399, 90061)], ['00:03:34', '23:59:59', '1-01:01:01'])


if __name__ == '__main__':
    unittest.main()
