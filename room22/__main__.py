"""python -m room22 WHAT [ID] [FILE]

  init       make the keys and the random company
  serve      open the door
  store      the storage program (only for the systemd version, see deploy/)

  visits     the last visits                 people     only visits by a person
  replay ID  watch a visit again             timeline ID  what happened, in plain words
  families   attackers with the same habits  report     numbers of the last 7 days
  live [ID]  watch who is here now, as they type
  ring       who holds the server, what is left on it, and the last fights
  why [ID]   why they left: with the proof, and how sure we are
  gaps       what attackers asked for and we cannot do yet
  cowrie [DAYS]  the events in the format of Cowrie, for other programs
  abuse [DAYS]   a list for AbuseIPDB, only with enough proof. It only prints it, nothing is sent.
  iocs [DAYS]    files, links, pools, wallets and keys of attackers, with how sure we are
  uploads    files that attackers brought    company    who can go where in your fake company
  sample SHA FILE  unpack a kept file. It is real malware: do this on a throw-away machine.
"""
import argparse
import asyncio
import json
import os
import random
import sys
import time

SHOW = ('visits', 'people', 'replay', 'timeline', 'families', 'report', 'uploads', 'company', 'sample', 'live', 'ring', 'why', 'gaps')
GIVE = ('cowrie', 'abuse', 'iocs')


def init(folder, again=False):
    """Make the keys and the random seed that shapes the fake company."""
    seed = os.path.join(folder, 'seed.json')
    if os.path.exists(seed):
        if again:
            return
        sys.exit('Already made: %s' % folder)
    import asyncssh
    os.makedirs(os.path.join(folder, 'keys'), mode=0o700, exist_ok=True)
    for name, kind, extra in (('rsa', 'ssh-rsa', {'key_size': 3072}), ('ecdsa', 'ecdsa-sha2-nistp256', {}), ('ed25519', 'ssh-ed25519', {})):
        path = os.path.join(folder, 'keys', name)
        asyncssh.generate_private_key(kind, **extra).write_private_key(path)
        os.chmod(path, 0o600)
    with open(seed, 'w', encoding='utf-8') as f:
        json.dump({'seed': os.urandom(16).hex(), 'boot': int(time.time() - random.SystemRandom().randint(60, 280) * 86400)}, f)
    os.chmod(seed, 0o600)
    print('Room 22 is ready in', folder)


def settings(folder):
    path = os.path.join(folder, 'room22.toml')
    if not os.path.exists(path):
        return {}
    import tomllib
    with open(path, 'rb') as f:
        return tomllib.load(f)


def main():
    p = argparse.ArgumentParser(prog='room22', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('what', choices=('init', 'serve', 'store') + SHOW + GIVE, metavar='WHAT')
    p.add_argument('id', nargs='?')
    p.add_argument('file', nargs='?')
    p.add_argument('--data', default=os.environ.get('STATE_DIRECTORY') or 'data')
    p.add_argument('--port', type=int)
    p.add_argument('--speed', type=float, default=1)
    a = p.parse_args()
    if a.what == 'init':
        return init(a.data)
    if a.what == 'store':
        from .vault import run
        if a.id == 'init':                                   # before the first start: make the company
            init(a.data, again=True)
            for name in ('room22.toml', 'ring.json', 'rings.json', 'bell.toml'):
                path = os.path.join(a.data, name)
                if not os.path.exists(path):                 # systemd wants every file it hands over to exist
                    open(path, 'x', encoding='utf-8').close()
            return None
        return run(a.data, settings(a.data), 3 if os.environ.get('LISTEN_FDS') else 0)
    if a.what == 'serve':
        from .door import MISSING, serve
        inside = 'CREDENTIALS_DIRECTORY' in os.environ       # started by systemd, in the locked room
        extra = {} if inside else settings(a.data)
        if a.port:
            extra['port'] = a.port
        if not inside and not os.path.exists(os.path.join(a.data, 'seed.json')):
            init(a.data)
        if MISSING:
            print('The nettle library is missing (libnettle8 on Ubuntu). It works, but scanners can see that this is not OpenSSH.')
        if not inside:
            print('Room 22 is open on %s port %s. Press Ctrl+C to close it.' % (extra.get('listen', '127.0.0.1'), extra.get('port', 2222)))
        return asyncio.run(serve(a.data, extra, locked=inside))
    if a.what in GIVE:
        from . import export
        return getattr(export, a.what)(a.data, a.id, a.file)
    from . import story, why
    getattr(why if a.what in ('why', 'gaps') else story, a.what)(a.data, a.id, a.file if a.what == 'sample' else a.speed)


if __name__ == '__main__':
    try:
        main()
    except (KeyboardInterrupt, BrokenPipeError):
        pass
