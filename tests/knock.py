"""A short visit to a room that is already open: knock.py PORT"""
import asyncio
import hashlib
import sys

import asyncssh


async def main(port):
    for _ in range(4):
        try:
            c = await asyncssh.connect('127.0.0.1', port, username='root', password='123456', known_hosts=None, client_keys=None, config=None, agent_path=None)
            break
        except asyncssh.PermissionDenied:
            pass
    else:
        sys.exit('the door never opened')
    print('Inside as', (await c.run('id')).stdout.strip())
    async with c.start_sftp_client() as sftp:
        async with sftp.open('/tmp/note', 'w') as f:
            await f.write('hello\n')
    seen = (await c.run('sha256sum /tmp/note')).stdout.split()[0]
    c.close()
    await c.wait_closed()
    sys.exit(seen != hashlib.sha256(b'hello\n').hexdigest())

asyncio.run(asyncio.wait_for(main(int(sys.argv[1])), 50))
