"""The bell: a short message on your phone when a person comes in.

This program is the only one that may use the internet, so it knows almost
nothing. The storage program leaves a small list of the last persons: a
time, a country is not known here, and the start of the visit's ID. No
command, no password and no address goes out.

It is off until you give it a place to ring, in bell.toml:

    url = "https://ntfy.sh/a-long-secret-word-you-choose"

Everybody who knows that word can read the messages, so choose a long one.
"""
import json
import os
import re
import sys
import time
import urllib.request

LATE = 900                           # a visit older than this is no news


def news(rings, last, now):
    """The visits we have to tell about. Never more than three."""
    return [r for r in rings if isinstance(r, dict) and isinstance(r.get('t'), (int, float)) and last < r['t'] and now - LATE < r['t'] <= now + 5 and re.fullmatch(r'[0-9a-f]{10}', str(r.get('id')))][-3:]


def words(r):
    return 'A person is in Room 22 since %s UTC. Watch: sudo room22 live %s' % (time.strftime('%H:%M', time.gmtime(r['t'])), r['id'][:4])


def ring(url, text, open_=urllib.request.urlopen):
    if not url.startswith('https://'):
        raise ValueError('The address must start with https://')
    ask = urllib.request.Request(url, text.encode(), {'Title': 'Room 22', 'User-Agent': 'room22'}, method='POST')
    with open_(ask, timeout=10) as answer:
        return answer.status


def run(open_=urllib.request.urlopen):
    given, state = os.environ['CREDENTIALS_DIRECTORY'], os.path.join(os.environ['STATE_DIRECTORY'], 'last')
    import tomllib
    with open(os.path.join(given, 'bell'), 'rb') as f:
        url = tomllib.load(f).get('url', '')
    if not url:
        return
    with open(os.path.join(given, 'rings'), encoding='utf-8') as f:
        rings = json.loads(f.read(100000) or '[]')
    try:
        with open(state, encoding='utf-8') as f:
            last = float(f.read(40))
    except (OSError, ValueError):
        last = 0.0
    for r in news(rings, last, time.time()):
        ring(url, words(r), open_)
        with open(state, 'w', encoding='utf-8') as f:
            f.write(str(r['t']))


if __name__ == '__main__':
    try:
        run()
    except (OSError, ValueError) as e:
        sys.exit('The bell did not ring: %s' % type(e).__name__)
