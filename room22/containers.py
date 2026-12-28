"""docker, on the machine that builds and runs the company's software.

The containers are small machines of their own (world.py makes them), so
"docker exec -it registry sh" brings the visitor inside one. Starting a new
container with the whole disk mounted, the usual way to take over a server,
gives a shell on the fake disk and a line in the log.
"""
import json
import re
import time

from .commands import options, program, table
from .shell import Shell


def since(s):
    """How Docker writes a time: "3 months", "About an hour"."""
    s = int(s)
    for limit, unit, one, many in ((60, 1, '1 second', 'seconds'), (3600, 60, 'About a minute', 'minutes'), (172800, 3600, 'About an hour', 'hours'), (1209600, 86400, '', 'days'), (5184000, 604800, '', 'weeks'), (63072000, 2592000, '', 'months')):
        if s < limit:
            return one if s // unit == 1 and one else '%d %s' % (s // unit, many) if s else 'Less than a second'
    return '%d years' % (s // 31536000)


def boxes(sh):
    """[(facts, running?)] of all containers of this machine."""
    lay = sh.layer.boxes
    return [(b, lay.get(b['name'], 'up') == 'up') for b in sh.world.boxes + lay.get(None, []) if lay.get(b['name']) != 'gone']


def find(sh, name):
    return next(((b, up) for b, up in boxes(sh) if b['name'] == name or len(name) >= 2 and b['id'].startswith(name)), (None, False))


def machine(sh, b):
    from .world import World
    co = sh.world.co
    key = 'box:' + b['name']
    if key not in co.machines:
        if sum(k.startswith('box:') for k in co.machines) > 8:
            for k in [k for k in co.machines if k.startswith('box:')]:
                del co.machines[k]
        host = sh.world
        facts = dict(host=b['id'][:12], ip=b['ip'], mac='02:42:ac:%02x:00:%02x' % (int(b['ip'].split('.')[1]), int(b['ip'].split('.')[3])), cpu=host.cpu, cores=host.cores, mem_kb=host.mem_kb, disk_gb=host.disk_gb, uuid=host.uuid, boot=int(time.time() - b['days'] * 86400 - 4000))
        w = co.machines[key] = World(co, 'box', facts, b)
        env = {'freight-api-1': ('/app/server.js', "const http = require('http');\nconst { connect } = require('./db');\nhttp.createServer(require('./routes')).listen(8080);\n"),
               'freight-tracker-1': ('/app/worker.py', 'import os, time\nfrom queue_client import Queue\n\nq = Queue(os.environ["QUEUE_URL"])\nwhile True:\n    q.handle_next()\n')}.get(b['name'])
        if env:
            w.file(env[0], env[1])
            node = host.disk.nodes['/opt/stacks/freight/.env']
            w.file('/app/.env', node.data, mode=0o640, tag='bait')
    return co.machines[key]


def step_in(sh, b, command, live):
    w = machine(sh, b)
    layer = sh.guest.layer(w) if sh.guest else type(sh.layer)(w.disk, sh.layer.purse)
    new = Shell(w, layer, 'root', sh.event, live, (sh.visitor, sh.visitor_port), sh.guest)
    new.width, new.height, new.quiet = sh.width, sh.height, True
    new.cwd = '/app' if layer.raw('/app') else '/'
    if not command.endswith('bash'):
        new.name, new.vars['PS1'] = 'sh', '\\w # ' if 'alpine' in b['image'] or b['image'].startswith('registry') else '# '
    for k in ('SSH_CLIENT', 'SSH_CONNECTION', 'SSH_TTY'):
        new.vars.pop(k, None)
        new.exported.discard(k)
    layer.shell = new
    sh.event('move', to=b['name'], role='container', user='root', how='docker')
    return new


def shaped(form, heads, rows):
    """docker ps --format "{{.Names}} {{.Status}}": the columns somebody asked for."""
    names = {'Names': 'NAMES', 'RunningFor': 'CREATED', 'CreatedSince': 'CREATED', 'CreatedAt': 'CREATED', 'ID': 'IMAGE ID' if 'IMAGE ID' in heads else 'CONTAINER ID', 'State': 'STATUS'}
    word = re.compile(r'\{\{\s*(json )?\.?(\w*)[^}]{0,60}\}\}')
    whole, form = form[:6] == 'table ', (form[6:] if form[:6] == 'table ' else form)[:300].replace('\\t', '\t').replace('\\n', '\n')
    if form in ('json', '{{json .}}'):
        return ''.join(json.dumps({{'CREATED': 'RunningFor', 'NAMES': 'Names'}.get(h, 'ID' if h[-3:] == ' ID' else h.title()): v for h, v in zip(heads, r)}) + '\n' for r in rows)
    for m in word.finditer(form):
        if names.get(m[2], m[2].upper()) not in heads and m[2]:
            return None

    def cell(row, title=False):
        def one(m):
            head = names.get(m[2], m[2].upper())
            value = ('STATE' if m[2] == 'State' else head) if title else row[heads.index(head)] if head in heads else ''
            value = ('exited' if value[:2] != 'Up' else 'running') if m[2] == 'State' and not title else value
            return json.dumps(value) if m[1] and not title else value
        return word.sub(one, form)
    if whole:
        return table([cell(None, True).split('\t')] + [cell(r).split('\t') for r in rows], gap=3)
    return ''.join(cell(r) + '\n' for r in rows)


@program('docker', on='build nowhere')
def docker(sh, args, io):
    args, form = list(args), None
    for i, a in enumerate(args[1:], 1):              # --format has a value, wherever it stands
        if a.startswith('--format=') or a == '--format' or a == '-f' and 'inspect' in args[:i]:
            form = a.partition('=')[2] if '=' in a else (args[i + 1:i + 2] or [''])[0]
            del args[i:i + (1 if '=' in a else 2)]
            break
        if args[1] in ('exec', 'run'):
            break
    flags, words = options(['docker'] + args[1:], '') if len(args) < 2 or args[1] not in ('exec', 'run', 'logs', 'inspect') else ({}, args[1:])
    if sh.uid and 998 not in sh.gids:
        io.err('Got permission denied while trying to connect to the Docker daemon socket at unix:///var/run/docker.sock: Get "http://%2Fvar%2Frun%2Fdocker.sock/v1.24/containers/json": dial unix /var/run/docker.sock: connect: permission denied\n')
        return 1
    if sh.world.role != 'build':
        io.err('Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?\n')
        return 1
    if 'v' in flags or 'version' in flags:
        io.out('Docker version 24.0.7, build afdd53b\n')
        return 0
    verb, rest = (words[0], words[1:]) if words else ('', [])
    if verb == 'container' and rest:
        verb, rest = {'ls': 'ps', 'list': 'ps'}.get(rest[0], rest[0]), rest[1:]
    if verb == 'image' and rest[:1] == ['ls']:
        verb = 'images'
    now = sh.now()
    if verb == 'ps':
        rows = [[b['id'][:12], b['image'], b['cmd'], since(b['days'] * 86400) + ' ago', 'Up ' + since(now - max(sh.boot(), now - b['days'] * 86400)) if up else 'Exited (0) 2 minutes ago', b['ports'] if up else '', b['name']] for b, up in boxes(sh) if up or 'a' in flags]
        heads = ['CONTAINER ID', 'IMAGE', 'COMMAND', 'CREATED', 'STATUS', 'PORTS', 'NAMES']
        text = ''.join(r[0] + '\n' for r in rows) if 'q' in flags else shaped(form, heads, rows) if form else table([heads] + rows, gap=3)
        if text is None:
            io.err('failed to execute template: template: :1:2: executing "" at <%s>: can\'t evaluate field in type *formatter.ContainerContext\n' % form[:60])
            return 1
        io.out(text)
    elif verb == 'images':
        rows = [[b['image'].rpartition(':')[0], b['image'].rpartition(':')[2], sh.world.hexes(b['image'], 12), since(b['days'] * 86400 + 500000) + ' ago', '%dMB' % (90 + len(b['image']) * 7)] for b in sh.world.boxes]
        rows += [['node', '20', sh.world.hexes('node', 12), '2 months ago', '1.1GB'], ['alpine', '3.18', sh.world.hexes('alpine', 12), '3 months ago', '7.34MB']]
        heads = ['REPOSITORY', 'TAG', 'IMAGE ID', 'CREATED', 'SIZE']
        io.out(''.join(r[2] + '\n' for r in rows) if 'q' in flags else (shaped(form, heads, rows) or '') if form else table([heads] + rows, gap=3))
    elif verb == 'exec':
        opts = []
        while rest and rest[0][:1] == '-':
            opts.append(rest.pop(0))
            if opts[-1] in ('-u', '-w', '-e') and rest:
                rest.pop(0)
        b, up = find(sh, rest[0]) if rest else (None, False)
        if b is None or not up or len(rest) < 2:
            io.err('"docker exec" requires at least 2 arguments.\nSee \'docker exec --help\'.\n' if len(rest) < 2 else 'Error response from daemon: %s\n' % ('No such container: %s' % rest[0][:60] if b is None else 'Container %s is not running' % b['id']))
            return 1
        command = ' '.join(rest[1:])
        asks = re.fullmatch(r'(/bin/|/usr/bin/)?(ba|da|a)?sh( -i)?', command)
        if asks and any('t' in o for o in opts) and sh.tty:
            sh.next = step_in(sh, b, command, True)
            return 0
        inside = step_in(sh, b, 'exec', False)
        shown, _ = inside.run(re.sub(r'^(?:/bin/)?(?:ba)?sh -c ', '', command) if ' -c ' in command else command, '' if io.stdin.keys else io.stdin.all())
        for fd, text in shown:
            (io.out if fd == 1 else io.err)(text)
        return inside.status
    elif verb == 'run':
        opts, image = [], None
        while rest and rest[0][:1] == '-':
            o = rest.pop(0)
            opts.append(o)
            if o in ('-v', '--volume', '-e', '--name', '-p', '-w', '-u', '--mount', '--network', '--pid', '--entrypoint', '-h', '--ipc', '--device', '--cap-add', '--security-opt', '--restart') and rest:
                opts.append(rest.pop(0))
        image, command = (rest[0], ' '.join(rest[1:])) if rest else (None, '')
        if not image:
            io.err('"docker run" requires at least 1 argument.\nSee \'docker run --help\'.\n')
            return 1
        sh.event('escape', how=('docker run %s %s %s' % (' '.join(opts), image, command))[:300])
        have = image.split(':')[0] in ('alpine', 'node', 'registry', 'rabbitmq', 'grafana/grafana') or any(b['image'] == image for b in sh.world.boxes)
        if not have:
            io.err("Unable to find image '%s' locally\n" % (image if ':' in image else image + ':latest'))
            sh.delay += 4
            io.err('docker: Error response from daemon: Get "https://registry-1.docker.io/v2/": proxyconnect tcp: Forbidden.\nSee \'docker run --help\'.\n')
            return 125
        mount = next((o for i, o in enumerate(opts) if opts[i - 1] in ('-v', '--volume') or o.startswith(('-v=', '--volume='))), '')
        if mount.startswith('/:') and sh.tty and any('t' in o for o in opts if o[:2] != '--'):
            from .apps import inner         # they own the machine now, or think so
            sh.next = inner(sh, 'sh', 'root')
            sh.next.cwd = '/'
            return 0
        new = dict(id=sh.world.hexes(image + str(now), 64), name=next((opts[i + 1] for i, o in enumerate(opts[:-1]) if o == '--name'), 'brave_' + sh.world.rng.choice(['curie', 'hopper', 'noether', 'lovelace', 'meitner'])), image=image, cmd='"%s"' % (command[:20] or 'sh'), ports='', days=0, stack='', ip='172.17.0.9')
        mine = sh.layer.boxes.setdefault(None, [])
        if len(mine) < 10:
            mine.append(new)
        if any(o.startswith('-') and o[:2] != '--' and 'd' in o for o in opts):
            io.out(new['id'] + '\n')
            return 0
        if sh.tty and any('t' in o for o in opts if o[:2] != '--') and (not command or command.endswith('sh')):
            sh.next = step_in(sh, new, command or 'sh', True)
            return 0
        shown, _ = step_in(sh, new, 'run', False).run(command) if command else ([], 0)
        for fd, text in shown:
            (io.out if fd == 1 else io.err)(text)
    elif verb in ('stop', 'start', 'restart', 'kill', 'rm', 'pause', 'unpause'):
        for name in [r for r in rest if r[:1] != '-']:
            b, up = find(sh, name)
            if b is None:
                io.err('Error response from daemon: No such container: %s\n' % name[:60])
                return 1
            if verb == 'rm' and up and 'f' not in flags:
                io.err('Error response from daemon: You cannot remove a running container %s. Stop the container before attempting removal or force remove\n' % b['id'])
                return 1
            sh.event('service', name='container ' + b['name'], how=verb)
            sh.layer.boxes[b['name']] = {'rm': 'gone', 'stop': 'down', 'kill': 'down', 'pause': 'down'}.get(verb, 'up')
            sh.delay += .8 if verb in ('stop', 'restart') else .2
            io.out(name + '\n')
    elif verb == 'logs':
        b, _ = find(sh, [r for r in rest if r[:1] != '-'][-1]) if [r for r in rest if r[:1] != '-'] else (None, 0)
        if b is None:
            io.err('Error: No such container\n')
            return 1
        for i in range(12):
            t = now - (12 - i) * 41
            io.out({'freight-api-1': '%s INFO  GET /v2/shipments 200 %dms\n' % (time.strftime('%FT%TZ', time.gmtime(t)), 9 + i * 7 % 31), 'registry': 'time="%s" level=info msg="response completed" http.request.method=GET http.response.status=200\n' % time.strftime('%FT%TZ', time.gmtime(t))}.get(b['name'], '%s [info] message %d handled\n' % (time.strftime('%F %T', time.gmtime(t)), 88120 + i)))
    elif verb == 'inspect' and rest:
        b, up = find(sh, rest[-1])
        if b is None:
            io.out('[]\n')
            io.err('Error: No such object: %s\n' % rest[-1][:60])
            return 1
        node = sh.world.disk.nodes['/opt/stacks/freight/.env'] if b['stack'] == 'freight' else None
        secret = sh.opened('/opt/stacks/freight/.env', node).splitlines() if node else []
        facts = {'Id': b['id'], 'Name': '/' + b['name'], 'State': {'Status': 'running' if up else 'exited', 'Running': up}, 'Config': {'Hostname': b['id'][:12], 'Image': b['image'], 'Env': secret + ['PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin']},
                            'HostConfig': {'Privileged': False, 'NetworkMode': b['stack'] + '_default' if b['stack'] else 'bridge'}, 'NetworkSettings': {'IPAddress': b['ip']}}
        if form:
            def pick(m):
                value = facts
                for k in [k for k in m[2].split('.') if k]:
                    value = value.get(k) if isinstance(value, dict) else None
                return json.dumps(value) if m[1] else '<no value>' if value is None else str(value).lower() if isinstance(value, bool) else '[%s]' % ' '.join(map(str, value)) if isinstance(value, list) else 'map[...]' if isinstance(value, dict) else str(value)
            io.out(re.sub(r'\{\{\s*(json )?([.\w]{1,80})\s*\}\}', pick, form[:300]) + '\n')
        else:
            io.out(json.dumps([facts], indent=4) + '\n')
    elif verb in ('info', 'version'):
        io.out('Client: Docker Engine - Community\n Version:    24.0.7\n\nServer:\n Containers: %d\n  Running: %d\n Server Version: 24.0.7\n Storage Driver: overlay2\n Cgroup Driver: systemd\n Kernel Version: %s\n Operating System: %s\n CPUs: %d\n Total Memory: %.2fGiB\n Name: %s\n Docker Root Dir: /var/lib/docker\n Insecure Registries:\n  registry.borealine.internal:5000\n  127.0.0.0/8\n'
               % (len(boxes(sh)), sum(up for _, up in boxes(sh)), sh.world.system.kernel, sh.world.system.pretty, sh.world.cores, sh.world.mem_kb / 1048576, sh.world.host))
    elif verb == 'network':
        io.out(table([['NETWORK ID', 'NAME', 'DRIVER', 'SCOPE'], [sh.world.hexes('n1', 12), 'bridge', 'bridge', 'local'], [sh.world.hexes('n2', 12), 'freight_default', 'bridge', 'local'], [sh.world.hexes('n3', 12), 'host', 'host', 'local'], [sh.world.hexes('n4', 12), 'none', 'null', 'local']], gap=3))
    elif verb == 'volume':
        io.out('DRIVER    VOLUME NAME\nlocal     freight_queue\nlocal     monitoring_grafana\n')
    elif verb == 'stats':
        io.out(table([['CONTAINER ID', 'NAME', 'CPU %', 'MEM USAGE / LIMIT', 'MEM %']] + [[b['id'][:12], b['name'], '%.2f%%' % (.3 + i * .41), '%dMiB / %.2fGiB' % (60 + 21 * i, sh.world.mem_kb / 1048576), '%.2f%%' % (.2 + i * .1)] for i, (b, up) in enumerate(boxes(sh)) if up], gap=3))
    elif verb == 'compose':
        if rest[:1] == ['ps']:
            io.out(table([['NAME', 'IMAGE', 'SERVICE', 'STATUS', 'PORTS']] + [[b['name'], b['image'], b['name'].split('-')[1], 'Up', b['ports']] for b, up in boxes(sh) if up and b['stack']], gap=3))
        elif sh.layer.get('docker-compose.yml', sh.cwd) is None:
            io.err('no configuration file provided: not found\n')
            return 14
        else:
            io.err(''.join(' Container %s  Running\n' % b['name'] for b, up in boxes(sh) if up and b['stack']))
    elif verb in ('pull', 'login', 'push', 'build'):
        sh.event('outward', tool='docker', target=' '.join(words)[:200])
        sh.delay += 3
        io.err('Error response from daemon: Get "https://registry-1.docker.io/v2/": proxyconnect tcp: Forbidden\n')
        return 1
    else:
        io.out('\nUsage:  docker [OPTIONS] COMMAND\n\nA self-sufficient runtime for containers\n\nCommon Commands:\n  run         Create and run a new container from an image\n  exec        Execute a command in a running container\n  ps          List containers\n  images      List images\n  logs        Fetch the logs of a container\n')
        return 0 if not verb else 1
