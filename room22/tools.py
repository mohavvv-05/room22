"""The attackers' own programs. They play along, but they never run.

A real program from an attacker would attack other people from our address.
So nothing here starts anything. We only look at the name, the words behind
it and the files next to it, and then we show what such a program would show:
it stands in "ps", it uses the processor or the graphics card, it prints the
lines of a miner, and a scanner "finds" the servers of our fake company.
"""
import posixpath
import random
import re
import time

from .apps import Rest
from .kits import clues

MINER = re.compile(r'xmr|miner|monero|kdevtmpfs|kinsing|kswapd|kthread(?!add)|cnrig|minerd|cryptonight|stratum|pool|srbminer|\bgpu|cpu(miner|hog)|sysrv|\bphp-?fpmd?\b|donate', re.I)
CARD = re.compile(r't-?rex|lolminer|nbminer|gminer|teamred|phoenix|ethminer|bzminer|wildrig|onezero|rigel|--cuda|kawpow|ethash|etchash|autolykos|octopus|kheavyhash', re.I)
SCANNER = re.compile(r'scan|zmap|brute|kthreadadd|tsm|haiduc|hydra|medusa|\bssh\d*$|sshd?check|sparky|pnscan|\bspread|\bnmap|crack', re.I)
POOL = re.compile(r'(?:^|\s)(?:-o|--url|--server|-s|-S|--pool)[= ]?(?:[\w+]+://)?([\w.-]+\.[\w.-]+:\d{2,5})')


def sort_of(sh, path, args):
    """miner, card (a miner for graphics cards), scanner or bot"""
    words = path.rsplit('/', 1)[-1] + ' ' + ' '.join(args[1:])
    if SCANNER.search(words.split()[0]):
        return 'scanner'
    if CARD.search(words):
        return 'card' if sh.world.gpu else 'miner'
    if MINER.search(words) or POOL.search(words) or 'pools' in config(sh, path):
        return 'miner'
    return 'bot'


def config(sh, path):
    """The settings next to a program, when they brought them."""
    for name in ('config.json', 'config.txt', 'pools.txt'):
        node = sh.layer.raw(posixpath.join(posixpath.dirname(path), name))
        if node is not None and node.kind == 'f' and isinstance(node.data, str):
            return clues(node.data[:20000])
    return {}


def start(sh, path, args, io):
    """They start a program they brought. Returns its exit code."""
    kind = sort_of(sh, path, args)
    found = clues(' '.join(args)) or {}
    for k, v in config(sh, path).items():
        found.setdefault(k, v)
    pool = POOL.search(' ' + ' '.join(args[1:]))
    where = pool[1] if pool else found.get('pools', [''])[0]
    sh.event('tool', what={'card': 'miner'}.get(kind, kind), name=path.rsplit('/', 1)[-1][:80], **({'pool': where[:120]} if where else {}), **({'wallet': found['wallets'][0]} if found.get('wallets') else {}))
    if re.fullmatch(r'-{1,2}(version|V|help|h)', args[-1]) and len(args) == 2:
        io.out(('XMRig 6.21.0\n built on Nov 23 2023 with GCC 9.3.0\n features: 64-bit AES\n\nlibuv/1.44.2\nOpenSSL/1.1.1u\nhwloc/2.9.0\n' if kind == 'miner' else '') if args[-1][-1] in 'nV' else 'Usage: %s [OPTIONS]\n' % args[0])
        return 0
    row = sh.give_birth(path, args, kind)
    sh.delay += .3
    if sh.live(io) and kind != 'bot':
        sh.app = stay(sh, row, {'miner': miner, 'card': card, 'scanner': scanner}[kind](sh, args, where))
    elif kind == 'scanner' and io.o is not sh.normal:
        io.out(''.join(found_hosts(sh, args)))               # ./scan 10.0.0.0/8 > result.txt
        sh.delay += 4
    return 0


def stay(sh, row, lines):
    """The program holds the terminal, until Ctrl+C."""
    try:
        for text, wait in lines:
            yield text
            if (yield Rest(wait)):
                yield '^C\n'
                return 130
        return 0
    finally:
        sh.layer.dead.add(row['pid'])


def clock(t=None):
    t = time.time() if t is None else t
    return '[%s.%03d] ' % (time.strftime('%F %H:%M:%S', time.gmtime(t)), t % 1 * 1000)


def miner(sh, args, pool):
    """What XMRig, the most used miner, writes on the screen."""
    w, r, pool = sh.world, random.Random(), pool or 'localhost:3333'
    name, cores = w.cpu[0], w.cores
    yield (' * ABOUT        XMRig/6.21.0 gcc/9.3.0 (built for Linux x86-64, 64 bit)\n * LIBS         libuv/1.44.2 OpenSSL/1.1.1u hwloc/2.9.0\n * HUGE PAGES   supported\n * 1GB PAGES    disabled\n'
           ' * CPU          %s (1) 64-bit AES VM\n                L2:%.1f MB L3:%.1f MB %dC/%dT NUMA:1\n * MEMORY       %.1f/%.1f GB (%d%%)\n * DONATE       1%%\n * ASSEMBLY     auto:intel\n * POOL #1      %s algo auto\n'
           ' * COMMANDS     hashrate, pause, resume, results, connection\n' % (name, cores, int(w.cpu[6].split()[0]) / 1024, cores, cores, w.mem_kb * .4 / 1048576, w.mem_kb / 1048576, 40, pool)), .8
    high, rate = r.randint(3300000, 3400000), cores * r.uniform(330, 390)
    job = lambda: clock() + ' net      new job from %s diff 75000 algo rx/0 height %d (%d tx)\n' % (pool, high, r.randint(4, 60))
    yield clock() + ' net      use pool %s \n' % pool + job(), .1
    yield clock() + ' cpu      use argon2 implementation AVX2\n' + clock() + ' randomx  init dataset algo rx/0 (%d threads) seed %016x...\n' % (cores, r.getrandbits(64)), .4
    yield clock() + ' randomx  allocated 2336 MB (2080+256) huge pages 0% 0/1168 +JIT (374 ms)\n', 9.4
    yield clock() + ' randomx  dataset ready (9412 ms)\n' + clock() + ' cpu      use profile  rx  (%d threads) scratchpad 2048 KB\n' % cores + clock() + ' cpu      READY threads %d/%d (%d) huge pages 0%% 0/%d memory %d KB (9 ms)\n' % (cores, cores, cores, cores, cores * 2048), 12
    good, began = 0, time.time()
    while True:
        now = rate * r.uniform(.96, 1.02)
        long = time.time() - began > 60
        yield clock() + ' miner    speed 10s/60s/15m %.1f %s n/a H/s max %.1f H/s\n' % (now, '%.1f' % (rate * .99) if long else 'n/a', rate * 1.03), r.uniform(8, 25)
        if r.random() < .55:
            good += 1
            yield clock() + ' cpu      accepted (%d/0) diff 75000 (%d ms)\n' % (good, r.randint(31, 90)), r.uniform(4, 20)
        if r.random() < .3:
            high += 1
            yield job(), r.uniform(3, 15)


def card(sh, args, pool):
    """T-Rex, a miner for NVIDIA cards."""
    g, r, pool = sh.world.gpu, random.Random(), pool or 'localhost:4444'
    say = lambda text: time.strftime('%Y%m%d %H:%M:%S ', time.gmtime()) + text + '\n'
    yield say('T-Rex NVIDIA GPU miner v0.26.8 - [CUDA v11.10 | Linux]') + say('r.6d5ec2ee3bd2') + say('') + say('NVIDIA Driver version: ' + g['driver']) + say('+ GPU #0: [00:05.0] %s, %d MB' % (g['name'].replace('NVIDIA', 'NVIDIA'), g['mem'])) + say(''), .7
    yield say('Using protocol: stratum1.') + say('Connecting to %s...' % pool), .5
    yield say('Authorizing...') + say('Authorized successfully.'), 4
    good, rate = 0, r.uniform(43, 46)
    while True:
        good += 1
        yield say('[ OK ] %d/%d - %.2fMH/s, %dms ... GPU #0' % (good, good, rate * r.uniform(.98, 1.01), r.randint(28, 80))), r.uniform(6, 25)


def found_hosts(sh, args):
    """A scanner finds the other servers of the company, when it looks at our network."""
    net, text = sh.world.co.net, ' '.join(args[1:])
    far = re.search(r'\b(\d{1,3})\.(\d{1,3})(?:\.\d{1,3}){0,2}\b', text)
    if far and not net.startswith(far[1] + '.'):             # the internet: nobody answers us
        return []
    return ['%s:22 open  SSH-2.0-OpenSSH\n' % f['ip'] for role, f in sorted(sh.world.co.facts.items(), key=lambda x: int(x[1]['ip'].rsplit('.', 1)[1])) if role != sh.world.role]


def scanner(sh, args, _):
    r, hosts = random.Random(), found_hosts(sh, args)
    yield '[*] threads: %d  port: 22\n' % r.choice([200, 400, 500]), 1.5
    for i, h in enumerate(hosts):
        yield '[+] ' + h, r.uniform(1, 9)
    for i in range(r.randint(12, 30)):
        yield '\r[*] checked: %d  found: %d' % ((i + 1) * r.randint(900, 1100), len(hosts)), 2
    yield '\n[*] done\n', 0
