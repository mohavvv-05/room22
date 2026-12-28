"""Is it really like Linux? linux.json has hundreds of lines and what a real
Linux answered. Room 22 must say exactly the same.

To add lines: write them in a file, one on each line, and run

    python3 tests/test_like_linux.py new-lines.txt

It asks the real tools of your computer (in an empty folder) and shows where
Room 22 answers something else. With --keep the good ones are stored.
"""
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest

import helper
from room22.shell import Leave

BOOK = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'linux.json')
FILES = {
    'a.txt': 'root 1 0.5 /sbin/init\nwww 220 41.2 nginx: worker\nwww 221 3 nginx: worker\nmysql 900 99.9 mysqld --user=mysql\nbob 1200 0 bash\n\nbob 1201 12 vim notes.txt\n',
    'b.csv': 'id,name,city,km\n1,Anna,Oslo,120\n2,Ben,Bergen,45\n3,Cleo,Oslo,300\n4,Dan,,7\n5,"Eva",Hamburg,1200\n',
    'c.log': 'Jan 3 10:00:01 host sshd[12]: Failed password for root from 10.0.0.5 port 22 ssh2\nJan 3 10:00:04 host sshd[13]: Failed password for invalid user bob from 10.0.0.7 port 22 ssh2\nJan 3 10:01:00 host cron[9]: (root) CMD (/usr/bin/true)\nJan 3 10:02:00 host sshd[14]: Accepted password for deploy from 10.0.0.5 port 22 ssh2\n',
    'n.txt': '10\n9\n100\n1\n9\n-3\n2.5\n',
}


def ours(line):
    """What Room 22 answers."""
    sh = helper.sit('files')
    sh.run('mkdir /tmp/exam; cd /tmp/exam')
    for name, text in FILES.items():
        sh.layer.write('/tmp/exam/' + name, text)
    try:
        return helper.say(sh, line)
    except Leave:
        return ''.join(text for _, text in sh.shown)


def real(line):
    """What the computer we are on answers. Only for lines you wrote yourself."""
    with tempfile.TemporaryDirectory() as folder:
        for name, text in FILES.items():
            with open(os.path.join(folder, name), 'w') as f:
                f.write(text)
        r = subprocess.run(['bash', '-c', line], cwd=folder, capture_output=True, text=True, timeout=10, stdin=subprocess.DEVNULL, errors='surrogateescape',
                           env={'PATH': os.environ['PATH'], 'HOME': '/root', 'LANG': 'C.UTF-8', 'TZ': 'UTC'})
        return r.stdout, r.stderr


def same(mine, out, err):
    """The screen mixes answers and errors; only their order may differ."""
    return mine == out + err or bool(err) and sorted(mine.splitlines()) == sorted((out + err).splitlines())


class LikeLinux(unittest.TestCase):
    def test_same_answers(self):
        with open(BOOK, encoding='utf-8') as f:
            book = json.load(f)
        wrong = []
        for line, out, err in book:
            mine = ours(line)
            if not same(mine, out, err):
                wrong.append('%s\n   Linux:   %r\n   Room 22: %r' % (line, out + err, mine))
        self.assertGreater(len(book), 400)
        self.assertEqual(wrong, [], '%d of %d lines\n' % (len(wrong), len(book)) + '\n'.join(wrong[:20]))


if __name__ == '__main__':
    with open(BOOK, encoding='utf-8') as f:
        book = {line: [out, err] for line, out, err in json.load(f)} if os.path.exists(BOOK) else {}
    good = bad = 0
    for name in [a for a in sys.argv[1:] if a != '--keep']:
        with open(name, encoding='utf-8') as f:
            lines = [x.rstrip('\n').replace('\u2424', '\n') for x in f if x.strip()]
        for line in lines:
            out, err = real(line)
            err = re.sub(r'(?m)^bash: line \d+: ', 'bash: ', err)
            mine = ours(line)
            if same(mine, out, err):
                good, book[line] = good + 1, [out, err]
            else:
                bad += 1
                print('%s\n   Linux:   %r\n   Room 22: %r' % (line, out + err, mine))
    print(good, 'the same,', bad, 'different')
    if '--keep' in sys.argv:
        with open(BOOK, 'w', encoding='utf-8') as f:
            f.write('[\n' + ',\n'.join(json.dumps([line, *answer], ensure_ascii=True) for line, answer in book.items()) + '\n]\n')
