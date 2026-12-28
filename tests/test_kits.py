"""Kits: the tools attackers bring. We look inside, show them at work, and run nothing."""
import asyncio
import bz2
import collections
import gzip
import io
import json
import lzma
import tarfile
import time
import unittest
import zipfile

import kit
from helper import Lab, Person, plain, say, sit
from room22 import kits
from room22.lookat import Sums
from room22.node import Node
from room22.transfer import Whole


def brought(raw, name='kit.tgz'):
    """The file as if they had uploaded it."""
    whole, sums = Whole(collections.deque()), Sums()
    whole.add(raw)
    sums.add(raw)
    n = Node('f', raw[:65536].decode('utf-8', 'surrogateescape'), 0o644, 0, 0, time.time(), size=len(raw))
    n.sums = {**sums.facts(), 'whole': whole}
    return n


def with_kit(raw, name='/tmp/kit.tgz', **kw):
    sh = sit(**kw)
    sh.layer.put(name, brought(raw))
    return sh


class Kits(unittest.TestCase):
    def test_a_whole_kit(self):
        """Unpack, start, and look at it: the way the real one was used."""
        sh = with_kit(kit.kit())
        self.assertIn('kswapd0', say(sh, 'cd /tmp; mkdir .X291-unix; cd .X291-unix; tar xf ../kit.tgz; ls .rsync/a'))
        self.assertEqual(say(sh, 'cd .rsync; ./initall 2>/dev/null'), 'started\n')
        ps = say(sh, 'ps aux')
        self.assertIn('./kswapd0', ps)
        self.assertIn('/bin/bash ./c/go', ps)                 # a watchdog that never ends
        self.assertNotIn('kdevtmpfsi', ps)                    # their script killed our fake rival
        self.assertIn('.rsync/a/upd', say(sh, 'crontab -l'))
        kinds = [k for k, _ in sh.log]
        for k in ('inside', 'clue', 'tool', 'rival', 'cron'):
            self.assertIn(k, kinds)
        clue = next(d for k, d in sh.log if k == 'clue')
        self.assertEqual(clue['pools'], ['pool.test.example:3333'])
        self.assertEqual(sorted(d['what'] for k, d in sh.log if k == 'tool'), ['miner', 'scanner'])
        self.assertEqual(kinds.count('inside'), 1)

    def test_every_way_to_pack(self):
        tar = gzip.decompress(kit.kit(200_000))              # small: bz2 is slow, and there is a limit on time
        for name, raw in (('tar', tar), ('gz', gzip.compress(tar)), ('bz2', bz2.compress(tar)), ('xz', lzma.compress(tar))):
            names = [n for n, _ in kits.tar(raw)]
            self.assertIn('.rsync/a/kswapd0', names, name)
            self.assertEqual(dict(kits.tar(raw))['.rsync/c/kthreadadd'].size, 900000, name)
        for how in (zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED):
            f = io.BytesIO()
            with zipfile.ZipFile(f, 'w', how) as z:
                z.writestr('a/run.sh', '#!/bin/sh\necho hello from the kit\n')
                z.writestr('a/big', b'\x7fELF' + bytes(700000))
            sh = with_kit(f.getvalue(), '/tmp/k.zip')
            out = say(sh, 'cd /tmp && unzip k.zip && sh a/run.sh && ls -l a/big')
            self.assertIn('hello from the kit', out)
            self.assertIn('700004', out)

    def test_bombs_and_rubbish(self):
        """A small file that holds gigabytes, broken files, a path that climbs up."""
        before, kits.MOST_OUT = kits.MOST_OUT, 4 << 20
        self.addCleanup(setattr, kits, 'MOST_OUT', before)
        self.assertLessEqual(sum(len(kits.Loose(gzip.compress(bytes(20 << 20))).read(1 << 30)) for _ in '1'), (4 << 20) + kits.PIECE)
        began = time.process_time()
        for raw in (gzip.compress(bytes(20 << 20), 9), bz2.compress(bytes(6 << 20)), lzma.compress(bytes(20 << 20), preset=0), b'\x1f\x8b\x08\0' + bytes(100), b'PK\5\6' + bytes(18), b'PK\1\2' * 90 + b'PK\5\6' + bytes(18), b'\xfd7zXZ\0' + bytes(99), b'', b'ustar' * 300):
            for look in (kits.tar, kits.unzip):
                try:
                    self.assertIn(look(raw), (None, []))
                except (kits.zlib.error, kits.LZMAError, OSError, EOFError, ValueError):
                    pass
            self.assertIn(kits.inside(brought(raw)), (None, []))
        self.assertLess(time.process_time() - began, 6)
        kits.MOST_OUT = before
        slow = io.BytesIO()
        with tarfile.open(fileobj=slow, mode='w:gz', compresslevel=1) as t:
            i = tarfile.TarInfo('a')
            i.size = 40 << 20
            t.addfile(i, io.BytesIO(bytes(i.size)))
        self.addCleanup(setattr, kits, 'SECONDS', kits.SECONDS)
        kits.SECONDS, began = .1, time.process_time()
        kits.inside(brought(slow.getvalue()))
        self.assertLess(time.process_time() - began, .3)       # 40 MB would need much longer: the clock stopped it
        f = io.BytesIO()
        with tarfile.open(fileobj=f, mode='w') as t:
            for n in ('../../etc/passwd', '/etc/shadow', 'ok'):
                i = tarfile.TarInfo(n)
                i.size = 4
                t.addfile(i, io.BytesIO(b'evil'))
        sh = with_kit(f.getvalue(), '/root/up.tar')
        say(sh, 'cd /root; tar xf up.tar')
        self.assertNotIn('evil', say(sh, 'cat /etc/passwd /etc/shadow'))
        self.assertEqual(say(sh, 'cat ok etc/shadow'), 'evilevil')

    def test_card(self):
        sh = sit('gpu')
        self.assertIn('RTX A5000', say(sh, 'nvidia-smi'))
        self.assertEqual({len(line) for line in say(sh, 'nvidia-smi').split('\n')[1:] if line}, {89})
        self.assertEqual(say(sh, 'nvidia-smi --query-gpu=name --format=csv,noheader'), 'NVIDIA RTX A5000\n')
        self.assertIn('not found', say(sit('files'), 'nvidia-smi 2>&1'))
        say(sh, "printf '\\x7fELF\\x02\\x01\\x01\\0\\0\\0\\0\\0\\0\\0\\0\\0\\x02\\0\\x3e\\0' > /tmp/t-rex; chmod +x /tmp/t-rex; /tmp/t-rex -a kawpow -o pool.example:4444 &")
        self.assertRegex(say(sh, 'nvidia-smi'), r'/tmp/t-rex +\d+MiB')
        self.assertGreaterEqual(int(say(sh, 'nvidia-smi --query-gpu=power.draw --format=csv,noheader,nounits').split('.')[0]), 220)
        say(sh, 'pkill t-rex')
        self.assertNotIn('t-rex', say(sh, 'nvidia-smi; ps aux'))

    def test_a_person_watches_a_miner(self):
        """In a terminal it shows its lines, until Ctrl+C."""
        async def go():
            async with Lab(front='gpu') as lab:
                conn = await lab.login()
                async with conn.start_sftp_client() as sftp, sftp.open('/tmp/xmrig', 'wb') as f:
                    await f.write(kit.elf(5000, 3))
                async with Person(conn) as p:
                    await p.type('chmod +x /tmp/xmrig; cd /tmp\r')
                    out = plain(await p.type('./xmrig -o pool.example.org:3333 -u me\r', until='new job'))
                    self.assertIn('POOL #1      pool.example.org:3333', out)
                    await p.type('\x03')
                    self.assertNotIn('./xmrig -o', plain(await p.type('ps aux | grep -v grep | grep xmr\r')).split('\n', 1)[1])
                conn.close()
                await conn.wait_closed()
                await asyncio.sleep(.3)
                self.assertEqual(lab.events('bug'), [])
                self.assertEqual(lab.events('tool')[0]['pool'], 'pool.example.org:3333')
                self.assertNotIn('whole', json.dumps(lab.events()))
        asyncio.run(go())


if __name__ == '__main__':
    unittest.main()
