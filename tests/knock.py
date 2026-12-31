"""A short visit to a room that is already open: knock.py PORT [TELNET PORT]"""
import asyncio
import hashlib
import sys

import asyncssh


async def telnet(port):
    """The second door. The password is known from the first visit."""
    r, w = await asyncio.open_connection('127.0.0.1', port)
    for wait, say in ((b'login: ', b'root\r\n'), (b'Password: ', b'123456\r\n'), (b'>', b'sh\r\n'), (b'# ', b'echo $((6*7))$((1+1))\r\n'), (b'422', b'exit\r\n')):
        await asyncio.wait_for(r.readuntil(wait), 10)
        w.write(say)
    print('Inside by Telnet too')
    w.close()


async def main(port, second=0):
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
    if second:
        await telnet(second)
    sys.exit(seen != hashlib.sha256(b'hello\n').hexdigest())

asyncio.run(asyncio.wait_for(main(*map(int, sys.argv[1:])), 50))
