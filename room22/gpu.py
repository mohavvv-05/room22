"""The graphics card of the machine that reads number plates.

In our recordings attackers asked for "nvidia-smi" again and again: a big
card is worth money. So one machine has one. The numbers move like those of
a real card, and a miner that somebody "starts" makes it hot.
"""
import hashlib
import re
import time

from .apps import Rest
from .commands import options, program
from .living import wave

CARD = {'name': 'NVIDIA RTX A5000', 'mem': 24564, 'watt': 230, 'driver': '535.183.01', 'cuda': '12.2', 'chip': 'GA102GL [RTX A5000]'}


def users(sh):
    """[(process, MiB)] on the card."""
    return [(p, p['gpu']) for p in sh.everyone().values() if p.get('gpu')]


def now(sh):
    """What the card does at this moment."""
    g, t, rows = sh.world.gpu, sh.now(), users(sh)
    mining = any(p['pid'] not in sh.world.by_pid for p, _ in rows)
    use = 99 if mining else max(0, int(11 + 12 * wave(t - t % 2, 7, 31))) if rows else 0
    return {'util': 100 if mining and int(t) % 3 else use, 'mem': sum(m for _, m in rows) + 5, 'watt': int(g['watt'] * .985 + wave(t, 5)) if mining else 27 + use * 2, 'temp': int(74 + 2 * wave(t, 40)) if mining else 38 + use // 4,
            'fan': 71 if mining else 30, 'state': 'P2' if use else 'P8', 'clock': 1695 if use else 210}


def uuid(sh, world=None):
    h = hashlib.md5(('card:' + (world or sh.world).uuid).encode(), usedforsecurity=False).hexdigest()
    return 'GPU-%s-%s-%s-%s-%s' % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


FIELDS = {
    'name': (lambda sh, n: sh.world.gpu['name'], ''), 'gpu_name': (lambda sh, n: sh.world.gpu['name'], ''), 'count': (lambda sh, n: 1, ''), 'index': (lambda sh, n: 0, ''),
    'driver_version': (lambda sh, n: sh.world.gpu['driver'], ''), 'memory.total': (lambda sh, n: sh.world.gpu['mem'], 'MiB'), 'memory.used': (lambda sh, n: n['mem'], 'MiB'), 'memory.free': (lambda sh, n: sh.world.gpu['mem'] - n['mem'], 'MiB'),
    'utilization.gpu': (lambda sh, n: n['util'], '%'), 'utilization.memory': (lambda sh, n: n['util'] // 3, '%'), 'temperature.gpu': (lambda sh, n: n['temp'], ''), 'power.draw': (lambda sh, n: '%d.%02d' % (n['watt'], n['clock'] % 100), 'W'),
    'power.limit': (lambda sh, n: '%d.00' % sh.world.gpu['watt'], 'W'), 'fan.speed': (lambda sh, n: n['fan'], '%'), 'pstate': (lambda sh, n: n['state'], ''), 'uuid': (lambda sh, n: uuid(sh), ''), 'gpu_uuid': (lambda sh, n: uuid(sh), ''),
    'pci.bus_id': (lambda sh, n: '00000000:00:06.0', ''), 'gpu_bus_id': (lambda sh, n: '00000000:00:06.0', ''), 'clocks.gr': (lambda sh, n: n['clock'], 'MHz'), 'clocks.sm': (lambda sh, n: n['clock'], 'MHz'), 'clocks.mem': (lambda sh, n: 8000 if n['util'] else 405, 'MHz'),
    'timestamp': (lambda sh, n: time.strftime('%Y/%m/%d %H:%M:%S.000', time.gmtime(sh.now())), '')}


def page(sh):
    g, n, rows = sh.world.gpu, now(sh), users(sh)
    line = '+' + '-' * 87 + '+\n'
    out = (time.strftime('%a %b %e %H:%M:%S %Y       \n', time.gmtime(sh.now())) + line + '| NVIDIA-SMI %-23sDriver Version: %-13sCUDA Version: %-9s|\n' % (g['driver'], g['driver'], g['cuda'])
           + '|-----------------------------------------+----------------------+----------------------+\n'
           '| GPU  Name                 Persistence-M | Bus-Id        Disp.A | Volatile Uncorr. ECC |\n| Fan  Temp   Perf          Pwr:Usage/Cap |         Memory-Usage | GPU-Util  Compute M. |\n'
           '|                                         |                      |               MIG M. |\n|=========================================+======================+======================|\n'
           '|   0  %-31sOn  | 00000000:00:06.0 Off |                  Off |\n| %2d%%   %2dC    %s            %4dW / %3dW | %6dMiB / %5dMiB | %6d%%      Default |\n'
           '|                                         |                      |                  N/A |\n+-----------------------------------------+----------------------+----------------------+\n' % (
               g['name'][:26], n['fan'], n['temp'], n['state'], n['watt'], g['watt'], n['mem'], g['mem'], n['util']))
    out += (' ' * 89 + '\n' + line + '| Processes:' + ' ' * 76 + '|\n|  GPU   GI   CI        PID   Type   Process name                            GPU Memory |\n'
            '|        ID   ID                                                             Usage      |\n|' + '=' * 87 + '|\n')
    for p, m in rows:
        name = p.get('exe') or p['cmd'].split()[0]
        out += '|    0   N/A  N/A %9d      C   %-39s %7dMiB |\n' % (p['pid'], name if len(name) < 39 else '...' + name[-35:], m)
    return out + ('' if rows else '|  No running processes found' + ' ' * 59 + '|\n') + line


@program('nvidia-smi', on='gpu')
def nvidia_smi(sh, args, io):
    flags, rest = options(args, 'lidf')
    n, words = now(sh), ' '.join(args[1:])
    if '-h' in args or '--help' in args:
        io.out('NVIDIA System Management Interface -- v%s\n\nNVSMI provides monitoring information for Tesla and select Quadro devices.\n\nnvidia-smi [OPTION1 [ARG1]] [OPTION2 [ARG2]] ...\n\n    -h,   --help                Print usage information and exit.\n'
               '    -L,   --list-gpus           Display a list of GPUs connected to the system.\n    -q,   --query               Display GPU or Unit info.\n    -l,   --loop=               Probe until Ctrl+C at specified second interval.\n' % sh.world.gpu['driver'])
        return 0
    if '-L' in args or '--list-gpus' in args:
        io.out('GPU 0: %s (UUID: %s)\n' % (sh.world.gpu['name'], uuid(sh)))
        return 0
    m = re.search(r'--query-(gpu|compute-apps|accounted-apps)=(\S+)', words)
    if m:
        form = (re.search(r'--format=(\S+)', words) or [0, ''])[1].split(',')
        if 'csv' not in form:
            io.out('"--format=" switch is missing. Please run \'nvidia-smi -h\' for help.\n\n')
            return 2
        names = m[2].split(',')[:20]
        table = FIELDS if m[1] == 'gpu' else {}
        rows = [None] if m[1] == 'gpu' else users(sh)
        apps = {'pid': lambda p, x: p['pid'], 'process_name': lambda p, x: p.get('exe') or p['cmd'].split()[0], 'name': lambda p, x: p.get('exe') or p['cmd'].split()[0], 'used_memory': lambda p, x: x, 'used_gpu_memory': lambda p, x: x, 'gpu_uuid': lambda p, x: uuid(sh)}
        bad = next((x for x in names if x not in (table or apps)), None)
        if bad:
            io.out('Field "%s" is not a valid field to query.\n\n' % bad[:60])
            return 2
        unit = lambda x: table[x][1] if table else 'MiB' if 'memory' in x else ''
        if 'noheader' not in form:
            io.out(', '.join(x + (' [%s]' % unit(x) if unit(x) else '') for x in names) + '\n')
        for r in rows:
            io.out(', '.join(str(table[x][0](sh, n) if table else apps[x](*r)) + (' ' + unit(x) if unit(x) and 'nounits' not in form else '') for x in names) + '\n')
        return 0
    if '-q' in args or '--query' in args:
        g = sh.world.gpu
        rows = [('Product Name', g['name']), ('Product Brand', 'NVIDIA RTX'), ('Persistence Mode', 'Enabled'), ('GPU UUID', uuid(sh)), ('Fan Speed', '%d %%' % n['fan']), ('Performance State', n['state']), ('FB Memory Total', '%d MiB' % g['mem']),
                ('FB Memory Used', '%d MiB' % n['mem']), ('Gpu Utilization', '%d %%' % n['util']), ('GPU Current Temp', '%d C' % n['temp']), ('Power Draw', '%d.00 W' % n['watt']), ('Current Power Limit', '%d.00 W' % g['watt'])]
        io.out('\n==============NVSMI LOG==============\n\n%-42s: %s\n%-42s: %s\n%-42s: %s\n\n%-42s: 1\nGPU 00000000:00:06.0\n' % ('Timestamp', time.strftime('%a %b %e %H:%M:%S %Y', time.gmtime(sh.now())), 'Driver Version', g['driver'], 'CUDA Version', g['cuda'], 'Attached GPUs')
               + ''.join('    %-38s: %s\n' % r for r in rows) + '\n')
        return 0
    if rest and rest[0] not in ('dmon', 'pmon') or rest and rest[0] in ('-i',):
        io.out('Invalid combination of input arguments. Please run \'nvidia-smi -h\' for help.\n\n')
        return 1
    if ('l' in flags or 'loop' in flags) and sh.live(io):
        sh.app = loop(sh, max(1, int(re.sub(r'\D', '', str(flags.get('l') or flags.get('loop') or '5')) or 5)))
        return 0
    io.out(page(sh))


def loop(sh, seconds):
    while True:
        yield page(sh)
        if (yield Rest(min(seconds, 60))):
            yield '^C\n'
            return 130


def furnish(w):
    """The files of the driver."""
    g = w.gpu
    w.file('/proc/driver/nvidia/version', 'NVRM version: NVIDIA UNIX x86_64 Kernel Module  %s  Sun May 12 19:39:15 UTC 2024\nGCC version:  gcc version 9.4.0 (Ubuntu 9.4.0-1ubuntu1~20.04.2) \n' % g['driver'], size=0, mode=0o444)
    w.file('/proc/driver/nvidia/gpus/0000:00:06.0/information', 'Model: \t\t %s\nIRQ:   \t\t 38\nGPU UUID: \t %s\nVideo BIOS: \t 94.02.6d.00.04\nBus Type: \t PCIe\nDMA Size: \t 47 bits\nDMA Mask: \t 0x7fffffffffff\nBus Location: \t 0000:00:06.0\nDevice Minor: \t 0\n'
           % (g['name'], uuid(None, w)), size=0, mode=0o444)
    from .node import Node
    for name in ('nvidia0', 'nvidiactl', 'nvidia-modeset', 'nvidia-uvm', 'nvidia-uvm-tools'):
        w.disk.add('/dev/' + name, Node('c', '', mode=0o666, mtime=w.boot))
    w.modules += ['nvidia_uvm', 'nvidia_drm', 'nvidia_modeset', 'nvidia', 'drm_kms_helper', 'drm']
    w.folder('/usr/local/cuda-12.2/bin')
    w.folder('/usr/local/cuda-12.2/lib64')
    w.link('/usr/local/cuda', '/usr/local/cuda-12.2')
    w.file('/usr/local/cuda-12.2/version.json', '{\n   "cuda" : {\n      "name" : "CUDA SDK",\n      "version" : "12.2.20230823"\n   },\n   "nvidia_driver" : {\n      "name" : "NVIDIA Linux Driver",\n      "version" : "535.104.05"\n   }\n}\n')
    w.sized('/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.' + g['driver'], 2070856)
    w.link('/usr/lib/x86_64-linux-gnu/libnvidia-ml.so.1', 'libnvidia-ml.so.' + g['driver'])
