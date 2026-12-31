"""The commands of "room22" must answer on a busy day too, and say the same as a slow reader would."""
import contextlib
import io
import json
import os
import random
import tempfile
import time
import tracemalloc
import unittest
from unittest import mock

import helper  # noqa: F401  (finds the package)
from room22 import export, families, log, story, why

T = 1798675200


class Busy(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp(prefix='room22-log-')
        self.addCleanup(__import__('shutil').rmtree, self.d)
        self.r, self.ids = random.Random(7), []

    def visit(self, t, ip, *more, ok=False, word='1234', person=None, end=True, client='telnet'):
        id_ = '%010x' % self.r.getrandbits(40)
        self.ids.append(id_)
        e = [('knock', {'client': client, 'hassh': None}), ('login', {'user': 'root', 'password': word, 'ok': ok, **({} if ok else {'no': 'other'})}), *more]
        e += [('person', {'yes': person, 'why': 'x'})] * (person is not None)
        e += [('close', {'seconds': 3.0, 'commands': len(more), 'tries': 1, 'why': 'done'})] * end
        return [{'t': round(t + i * .1, 3), 'ev': k, 'id': id_, 'ip': ip, **d} for i, (k, d) in enumerate(e)]

    def days(self, *days):
        for n, rows in enumerate(days):
            with open('%s/events-2026-12-%d.jsonl' % (self.d, 29 + n), 'w', encoding='utf-8') as f:
                f.writelines((x if isinstance(x, str) else json.dumps(x)) + '\n' for x in rows)

    def mixed(self):
        """Two days: many wrong passwords, some who come in, two at the same time, late events, broken lines."""
        cmd = lambda text: ('command', {'text': text, 'n': 1})
        days = []
        for day in range(2):
            rows, t = [], T + day * 86400
            for i in range(300):
                t += 20
                ip = '198.18.%d.9' % (i % 7)
                if i % 10 == 3:
                    v = self.visit(t, ip, cmd('uname -a'), cmd('cat /proc/%d/maps "ev": "bug"' % i), ('unknown', {'name': 'lockr'}), ok=True, person=i % 50 == 3)
                    late = {**v[3], 't': t + 900, 'late': True, 'text': 'echo late'}
                    dull = self.visit(t, '198.18.77.1')
                    rows += [v[0], dull[0], v[1], dull[1], *v[2:4], dull[2], *v[4:], *([late] if i % 20 == 3 else [])]
                elif i % 97 == 5:
                    rows += self.visit(t, ip, ('upload', {'name': 'k', 'path': '/k', 'size': 9, 'sha256': 'e' * 64, 'how': 'scp'}), ok=True)
                else:
                    rows += self.visit(t, ip, word='"ok": true' if i % 2 else 'x', end=i != 298)
            rows += [{'t': t, 'ev': 'repeat', 'ip': '198.18.5.5', 'since': t - 9, 'visits': 40, 'tries': 40, 'in': 2, 'commands': 9}, '{"t": 17986, "ev": "kno', '', '[1]']
            days.append(sorted((x for x in rows if isinstance(x, dict)), key=lambda e: e['t']) + [x for x in rows if isinstance(x, str)])
        self.days(*days)
        return [e for day in days for e in day if isinstance(e, dict)]

    def test_nothing_is_lost(self):
        """All visits, counted or unpacked, are the visits that a simple reader finds."""
        all_ = self.mixed()
        want = {v['id']: v for v in families.visits(all_)}
        self.assertEqual(list(log.events(self.d)), all_)
        total, seen = 0, set()
        for v, own, many in log.every(self.d):
            total += many
            seen.add(v['id'])
            self.assertEqual(v, want[v['id']])
            self.assertEqual(own, [e for e in all_ if e.get('id') == v['id']])
            if v['in']:
                self.assertEqual(many, 1)
        self.assertEqual(total, len(want))
        self.assertLessEqual({i for i, v in want.items() if v['in']}, seen)

    def test_another_order(self):
        """A line with its words in another order is slower to read, but it is not forgotten."""
        all_ = self.mixed()
        self.days([dict(reversed(e.items())) for e in all_], [])
        self.assertEqual(sum(many for *_, many in log.every(self.d)), len({e['id'] for e in all_ if 'id' in e}))
        self.assertEqual(len(families.visits(log.newest(self.d))), 40)

    def test_from_the_end(self):
        """The last 40 visits, also when a visit is cut by the edge of a block or by midnight."""
        all_ = self.mixed()
        want = [v for v in families.visits(all_) if v['commands'] or v['uploads']]
        for block in (700, 5000, 1 << 22):
            with mock.patch.object(log, 'BLOCK', block):
                self.assertEqual(families.visits(log.newest(self.d)), want[-40:])
                self.assertEqual(families.visits(log.newest(self.d, many=9999)), want)
                id_ = want[3]['id']
                self.assertEqual(log.one(self.d, 60, id_), [e for e in all_ if e.get('id') == id_])
        self.assertEqual(log.one(self.d, 60, want[-1]['id'][:6]), [e for e in all_ if e.get('id') == want[-1]['id']])
        for bad in (None, '', 'xyz', '.*', 'a' * 11, 'ffffffffff'):
            self.assertEqual(log.one(self.d, 60, bad), [])

    def test_kinds(self):
        """An attacker who types "ev": "bug" has not found a bug."""
        all_ = self.mixed()
        for block in (900, 1 << 22):
            with mock.patch.object(log, 'BLOCK', block):
                self.assertEqual(list(log.events(self.d, kinds=('bug',))), [])
                self.assertEqual(list(log.events(self.d, kinds=('unknown', 'repeat'))), [e for e in all_ if e['ev'] in ('unknown', 'repeat')])
                some = set(self.ids[::50])
                self.assertEqual(list(log.events(self.d, visits=some)), [e for e in all_ if e.get('id') in some])
        self.assertEqual(list(log.events(self.d, visits=set())), [])

    def shown(self, what, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            what(self.d, *args)
        return out.getvalue()

    def test_every_command_says_something(self):
        self.mixed()
        for what, word in ((story.visits, 'uname -a'), (story.people, 'person'), (story.families, 'visits from'), (story.report, r'Connections +740\n'), (story.uploads, 'e' * 64), (why.why, 'The last 7 days'), (why.gaps, 'What attackers asked'),
                           (export.iocs, 'Confidence'), (export.abuse, 'Categories'), (export.cowrie, 'cowrie.session.connect')):
            self.assertRegex(self.shown(what), word, what.__name__)
        self.assertEqual(self.shown(story.visits).count(' command'), 40)
        self.assertIn('Only counted, all repeats    80\n', self.shown(story.report))

    def test_an_empty_log_says_so(self):
        """No output at all looks like a broken program."""
        self.days([])
        for what in (story.visits, story.people, story.families, story.report, story.uploads, why.why, why.gaps):
            self.assertTrue(self.shown(what).strip(), what.__name__)

    def test_a_busy_day_fits(self):
        """30 December 2026: 350,000 lines. The old reader kept them all, and the server had no memory left."""
        rows = []
        for i in range(10000):
            rows += self.visit(T + i, '198.18.%d.%d' % (i % 5, i % 9))
        rows += self.visit(T + 10001, '198.18.99.9', ('command', {'text': 'id', 'n': 1}), ok=True)
        self.days(rows)
        del rows
        for what, args in ((story.visits, ()), (story.report, ()), (why.why, ())):
            tracemalloc.start()
            began = time.process_time()
            self.shown(what, *args)
            self.assertLess(tracemalloc.get_traced_memory()[1], 25e6, what.__name__)
            tracemalloc.stop()
            self.assertLess(time.process_time() - began, 30)
        self.assertRegex(self.shown(story.report), r'Connections +10001\n')

    def test_progress(self):
        """You see that it works, but a file never gets this line."""
        self.mixed()
        for tty in (True, False):
            err = io.StringIO()
            err.isatty = lambda tty=tty: tty
            with contextlib.redirect_stderr(err), mock.patch.object(log.time, 'monotonic', side_effect=iter(range(0, 99999, 5))):
                list(log.every(self.d))
            self.assertEqual('Reading the log: ' in err.getvalue(), tty)
            self.assertTrue(not tty or err.getvalue().endswith('\r\x1b[K'))


if __name__ == '__main__':
    unittest.main()
