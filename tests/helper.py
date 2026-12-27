"""Starts Room 22 on a private port, in a temporary folder, for the tests."""
import asyncio
import json
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import asyncssh                                              # noqa: E402

from room22 import door                                      # noqa: E402

KEYS = os.path.join(tempfile.gettempdir(), 'room22-test-keys-%d' % os.getuid())


class Lab:
    def __init__(self, **settings):
        self.settings = {'port': 0, 'max_per_ip': 100, **settings}

    async def __aenter__(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='room22-')
        self.folder = self.tmp.name
        os.mkdir(self.folder + '/keys')
        for name, kind in (('rsa', 'ssh-rsa'), ('ecdsa', 'ecdsa-sha2-nistp256'), ('ed25519', 'ssh-ed25519')):
            asyncssh.generate_private_key(kind).write_private_key(self.folder + '/keys/' + name)
        with open(self.folder + '/seed.json', 'w') as f:
            json.dump({'seed': 'test', 'boot': 1.78e9}, f)
        up = asyncio.Event()

        def ready(server, room):
            self.server, self.room, self.port = server, room, server.get_port()
            up.set()
        self.task = asyncio.create_task(door.serve(self.folder, self.settings, ready))
        await asyncio.wait({asyncio.create_task(up.wait()), self.task}, timeout=20, return_when=asyncio.FIRST_COMPLETED)
        if self.task.done():
            self.task.result()
        return self

    async def __aexit__(self, *_):
        self.server.close()
        await asyncio.sleep(.1)
        self.task.cancel()
        self.tmp.cleanup()

    def connect(self, user='root', password='123456', **kw):
        return asyncssh.connect('127.0.0.1', self.port, username=user, password=password, known_hosts=None,
                                client_keys=kw.pop('client_keys', None), config=None, agent_path=None, **kw)

    async def login(self, user='root', password='123456', **kw):
        """Try like a bot: the door only opens after a few attempts."""
        for _ in range(4):
            try:
                return await self.connect(user, password, **kw)
            except asyncssh.PermissionDenied:
                pass
        raise AssertionError('the door never opened')

    def events(self, kind=None):
        out = []
        for name in sorted(os.listdir(self.folder)):
            if name.startswith('events-'):
                with open(os.path.join(self.folder, name), encoding='utf-8') as f:
                    out += [json.loads(line) for line in f]
        return [e for e in out if kind is None or e['ev'] == kind]
