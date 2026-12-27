"""python -m room22 init | serve | visits | replay ID | families | report"""
import argparse
import asyncio
import json
import os
import random
import sys
import time


def init(folder):
    """Make the keys and the random seed that shapes the fake company."""
    import asyncssh
    os.makedirs(os.path.join(folder, 'keys'), mode=0o700, exist_ok=True)
    seed = os.path.join(folder, 'seed.json')
    if os.path.exists(seed):
        sys.exit('Already made: %s' % folder)
    for name, kind, extra in (('rsa', 'ssh-rsa', {'key_size': 3072}), ('ecdsa', 'ecdsa-sha2-nistp256', {}), ('ed25519', 'ssh-ed25519', {})):
        path = os.path.join(folder, 'keys', name)
        asyncssh.generate_private_key(kind, **extra).write_private_key(path)
        os.chmod(path, 0o600)
    with open(seed, 'w', encoding='utf-8') as f:
        json.dump({'seed': os.urandom(16).hex(), 'boot': int(time.time() - random.SystemRandom().randint(60, 280) * 86400)}, f)
    os.chmod(seed, 0o600)
    print('Room 22 is ready in', folder)


def main():
    p = argparse.ArgumentParser(prog='room22', description=__doc__)
    p.add_argument('what', choices=['init', 'serve', 'visits', 'replay', 'families', 'report'])
    p.add_argument('id', nargs='?')
    p.add_argument('--data', default=os.environ.get('STATE_DIRECTORY') or 'data')
    p.add_argument('--port', type=int)
    p.add_argument('--speed', type=float, default=1)
    a = p.parse_args()
    if a.what == 'init':
        return init(a.data)
    if a.what == 'serve':
        from .door import MISSING, serve
        settings, path = {}, os.path.join(a.data, 'room22.toml')
        if os.path.exists(path):
            import tomllib
            with open(path, 'rb') as f:
                settings = tomllib.load(f)
        if a.port:
            settings['port'] = a.port
        if not os.path.exists(os.path.join(a.data, 'seed.json')):
            init(a.data)
        if MISSING:
            print('The nettle library is missing (libnettle8 on Ubuntu). It works, but scanners can see that this is not OpenSSH.')
        if 'LISTEN_FDS' not in os.environ:
            print('Room 22 is open on %s port %s. Press Ctrl+C to close it.' % (settings.get('listen', '127.0.0.1'), settings.get('port', 2222)))
        return asyncio.run(serve(a.data, settings))
    from . import story
    getattr(story, a.what)(a.data, a.id, a.speed)


if __name__ == '__main__':
    try:
        main()
    except (KeyboardInterrupt, BrokenPipeError):
        pass
