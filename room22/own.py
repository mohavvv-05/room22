"""The words the shell knows by itself: export, read, set, trap, [ ... ].

They are not programs: they change the shell they are typed in.
"""
import re

from .commands import builtin, number, options, program, quote, which
from .patterns import matcher, shape
from .shell import Abort, Back, Leave, LoopJump, Map
from . import sums

KEYWORDS = set('if then else elif fi for while until do done case esac function select time { } ! [[ ]] in'.split())
NAME = re.compile(r'[A-Za-z_]\w*')


@builtin('exit', 'logout')
def leave(sh, args, io):
    if len(args) > 1 and not re.fullmatch(r'[+-]?\d+', args[1]):
        io.err('%s: exit: %s: numeric argument required\n' % (sh.prefix(), args[1][:60]))
        sh.status = 2
    else:
        sh.status = number(args[1]) & 255 if len(args) > 1 else sh.status
    raise Leave


def shown(text):
    return '"%s"' % re.sub(r'([\\"$`])', r'\\\1', text)


def describe(sh, name):
    """declare -p"""
    if name in sh.arrays:
        many = sh.arrays[name]
        items = ' '.join('[%s]=%s' % (k, shown(many[k])) for k in sh.keys(name))
        return 'declare -%s %s=(%s%s)\n' % ('A' if isinstance(many, Map) else 'a', name, items, ' ' if isinstance(many, Map) and items else '')
    sign = ('x' if name in sh.exported else '') + ('r' if name in sh.frozen else '')
    return 'declare -%s %s=%s\n' % (sign or '-', name, shown(sh.vars[name])) if name in sh.vars else None


@builtin('export', 'declare', 'typeset', 'local', 'readonly')
def export(sh, args, io):
    word, flags = args[0], ''.join(a[1:] for a in args[1:] if a[:1] == '-')
    names, code = [a for a in args[1:] if a[:1] not in ('-', '+')], 0
    if word == 'local' and not sh.scopes:
        io.err('%s: local: can only be used in a function\n' % sh.prefix())
        return 1
    if not names:
        if word in ('export', 'readonly') or 'x' in flags or 'r' in flags:
            pool = sh.exported if word == 'export' or 'x' in flags else sh.frozen
            io.out(''.join('declare -%s %s%s\n' % ('x' if pool is sh.exported else 'r', k, '=' + shown(sh.vars[k]) if k in sh.vars else '') for k in sorted(pool)))
        elif 'f' not in flags and 'F' not in flags:
            io.out(''.join(describe(sh, k) if 'p' in flags else '%s=%s\n' % (k, quote(sh.value(k) or '')) for k in sorted(set(sh.vars) | set(sh.arrays))))
        return 0
    for a in names:
        k, eq, v = a.partition('=')
        plain = k.rstrip('+').partition('[')[0]
        if not NAME.fullmatch(plain):
            io.err("%s: %s: `%s': not a valid identifier\n" % (sh.prefix(), word, a[:80]))
            code = 1
            continue
        if 'p' in flags:
            text = describe(sh, plain)
            io.out(text) if text else io.err('%s: %s: %s: not found\n' % (sh.prefix(), word, plain))
            code = code if text else 1
            continue
        if 'f' in flags:
            code = 0 if plain in sh.funcs else 1
            continue
        if word in ('local', 'declare', 'typeset') and sh.scopes and 'g' not in flags:
            sh.remember(plain)
        if ('A' in flags or 'a' in flags) and not isinstance(sh.arrays.get(plain), Map if 'A' in flags else dict):
            sh.arrays[plain] = Map() if 'A' in flags else {}
        if 'i' in flags:
            sh.numbers.add(plain)
        if plain in sh.given:
            sh.put(k, sh.given.pop(plain))
        elif eq:
            sh.put(k, v)
        if word == 'export' or 'x' in flags:
            sh.exported.discard(plain) if 'n' in flags else sh.exported.add(plain)
        if word == 'readonly' or 'r' in flags:
            sh.frozen.add(plain)
        if plain in ('HISTFILE', 'HISTSIZE'):
            sh.event('hide', how=a[:80])
    return code


@builtin('unset')
def unset(sh, args, io):
    flags, names = options(args)
    for a in names:
        name, _, key = a.rstrip(']').partition('[')
        if name in sh.frozen:
            io.err('%s: unset: %s: cannot unset: readonly variable\n' % (sh.prefix(), name))
            return 1
        if key and name in sh.arrays:
            sh.arrays[name].pop(sh.key(sh.arrays[name], key), None)
            continue
        if 'f' not in flags:
            known = name in sh.vars or name in sh.arrays
            sh.vars.pop(name, None)
            sh.arrays.pop(name, None)
            sh.exported.discard(name)
            sh.numbers.discard(name)
        if 'f' in flags or 'v' not in flags and not known:
            sh.funcs.pop(name, None)
        if a.startswith('HIST'):
            sh.event('hide', how='unset ' + a[:40])


@builtin('alias', 'unalias')
def alias(sh, args, io):
    code = 0
    for a in args[1:]:
        k, eq, v = a.partition('=')
        if args[0] == 'unalias':
            sh.aliases.pop(k, None) if k != '-a' else sh.aliases.clear()
        elif eq and len(sh.aliases) < 60:
            sh.aliases[k[:40]] = v[:300]
        elif k in sh.aliases:
            io.out("alias %s='%s'\n" % (k, sh.aliases[k]))
        elif k != '-p':
            io.err('%s: alias: %s: not found\n' % (sh.prefix(), k[:60]))
            code = 1
    if len(args) == 1:
        io.out(''.join("alias %s='%s'\n" % x for x in sorted(sh.aliases.items())))
    return code


def sum_of(sh, text):
    try:
        return sums.Sum(text, sh).run()
    except sums.Wrong as e:
        raise Abort(str(e)) from None


@builtin('let')
def let(sh, args, io):
    n = 0
    for a in args[1:]:
        try:
            n = sums.Sum(a, sh).run()
        except sums.Wrong as e:
            io.err('%s: let: %s\n' % (sh.prefix(), e))
            return 1
    return 0 if n else 1


FULL = {'errexit': 'e', 'nounset': 'u', 'xtrace': 'x', 'noglob': 'f', 'noexec': 'n', 'verbose': 'v', 'allexport': 'a', 'noclobber': 'C'}


@builtin('set')
def set_(sh, args, io):
    if len(args) == 1:
        io.out(''.join('%s=%s\n' % (k, quote(v) if v else '') for k, v in sorted(sh.vars.items())))
    i = 1
    while i < len(args):
        a = args[i]
        i += 1
        if a == '--' or a[:1] not in ('-', '+') or len(a) < 2:
            sh.args = args[i:] if a in ('--', '-') else args[i - 1:]
            break
        change = sh.flags.add if a[0] == '-' else sh.flags.discard
        for c in a[1:]:
            if c == 'o':
                name = args[i] if i < len(args) else None
                i += 1
                if name is None:
                    io.out(''.join('%-15s\t%s\n' % (k, 'on' if v in sh.flags else 'off') for k, v in sorted({**FULL, 'pipefail': 'pipefail', 'history': '' if not sh.tty else 'H'}.items())))
                elif name == 'history' and a[0] == '+':
                    sh.event('hide', how='set +o history')
                change(FULL.get(name, name)) if name else None
            elif c in 'abefhkmnptuvxBCEHPT':
                change(c)
            else:
                io.err('%s: set: %s%s: invalid option\nset: usage: set [-abefhkmnptuvxBCEHPT] [-o option-name] [--] [-] [arg ...]\n' % (sh.prefix(), a[0], c))
                return 2


@builtin('trap')
def trap(sh, args, io):
    rest = [a for a in args[1:] if a not in ('--', '-p')]
    if args[1:2] == ['-l']:
        io.out(' 1) SIGHUP\t 2) SIGINT\t 3) SIGQUIT\t 4) SIGILL\t 5) SIGTRAP\n 6) SIGABRT\t 7) SIGBUS\t 8) SIGFPE\t 9) SIGKILL\t10) SIGUSR1\n11) SIGSEGV\t12) SIGUSR2\t13) SIGPIPE\t14) SIGALRM\t15) SIGTERM\n')
    elif not rest:
        io.out(''.join("trap -- '%s' %s\n" % (v.replace("'", "'\\''"), k) for k, v in sh.traps.items()))
    else:
        names = {'0': 'EXIT', '1': 'SIGHUP', '2': 'SIGINT', '3': 'SIGQUIT', '15': 'SIGTERM'}
        for s in rest[1:20] or rest[:1]:
            s = names.get(s, s.upper())
            s = s if s in ('EXIT', 'ERR', 'DEBUG', 'RETURN') or s[:3] == 'SIG' else 'SIG' + s
            sh.traps.pop(s, None) if rest[0] == '-' or len(rest) == 1 else sh.traps.__setitem__(s[:20], rest[0][:2000])


@builtin('shopt', 'umask', 'ulimit', 'hash', 'bind', 'enable', 'disown', 'wait', 'jobs', 'bg', 'fg', 'complete', 'compgen', 'times', 'suspend', 'caller')
def quiet(sh, args, io):
    if args[0] == 'umask' and len([a for a in args[1:] if a[:1] != '-']) == 0:
        io.out('u=rwx,g=rx,o=rx\n' if '-S' in args else '0022\n')
    elif args[0] == 'ulimit':
        flag = args[1] if len(args) > 1 else ''
        if flag == '-a':
            io.out('core file size          (blocks, -c) 0\ndata seg size           (kbytes, -d) unlimited\nscheduling priority             (-e) 0\nfile size               (blocks, -f) unlimited\npending signals                 (-i) 15589\nmax locked memory       (kbytes, -l) 65536\nmax memory size         (kbytes, -m) unlimited\n'
                   'open files                      (-n) 1024\npipe size            (512 bytes, -p) 8\nPOSIX message queues     (bytes, -q) 819200\nreal-time priority              (-r) 0\nstack size              (kbytes, -s) 8192\ncpu time               (seconds, -t) unlimited\nmax user processes              (-u) 15589\nvirtual memory          (kbytes, -v) unlimited\nfile locks                      (-x) unlimited\n')
        elif len(args) < 3:
            io.out({'-n': '1024\n', '-u': '15589\n', '-c': '0\n', '-s': '8192\n'}.get(flag, 'unlimited\n'))
    elif args[0] in ('bg', 'fg'):
        io.err('%s: %s: %s\n' % (sh.prefix(), args[0], 'current: no such job' if sh.tty else 'no job control'))
        return 1
    elif args[0] == 'compgen':
        want = args[-1] if len(args) > 2 and args[-1][:1] != '-' else ''
        pool = set(sh.commands) | set(sh.builtins) if '-c' in args else set(sh.builtins) if '-b' in args else set(sh.users) if '-u' in args else set(sh.aliases) if '-a' in args else set()
        io.out(''.join(n + '\n' for n in sorted(pool) if n.startswith(want)))
    elif args[0] == 'hash' and len(args) == 1:
        io.out('hash: hash table empty\n')
    elif args[0] == 'times':
        io.out('0m0.031s 0m0.012s\n0m0.058s 0m0.044s\n')


@builtin('help')
def help_(sh, args, io):
    if len(args) > 1:
        if args[1] in sh.builtins:
            io.out('%s: %s [arguments]\n    A command of the shell itself. See "man bash".\n' % (args[1], args[1]))
            return 0
        io.err("%s: help: no help topics match `%s'.  Try `help help' or `man -k %s' or `info %s'.\n" % (sh.prefix(), args[1][:40], args[1][:40], args[1][:40]))
        return 1
    io.out("GNU bash, version %s(1)-release (x86_64-pc-linux-gnu)\nThese shell commands are defined internally.  Type `help' to see this list.\nType `help name' to find out more about the function `name'.\nUse `info bash' to find out more about the shell in general.\nUse `man -k' or `info' to find out more about commands not in this list.\n\n"
           "A star (*) next to a name means that the command is disabled.\n\n" % sh.world.system.bash)
    names = sorted(sh.builtins)
    half = (len(names) + 1) // 2
    io.out(''.join(' %-38s%s\n' % (a + ' [arg ...]', names[half + i] + ' [arg ...]' if half + i < len(names) else '') for i, a in enumerate(names[:half])))


@builtin(':', 'true')
@program('true')
def true(sh, args, io):
    return 0


@builtin('false')
@program('false')
def false(sh, args, io):
    return 1


@builtin('break', 'continue')
def jump(sh, args, io):
    if not sh.loops:
        io.err("%s: %s: only meaningful in a `for', `while', or `until' loop\n" % (sh.prefix(), args[0]))
        return 0
    raise LoopJump(args[0], min(sh.loops, max(1, number(args[1], 1))) if len(args) > 1 else 1)


@builtin('return')
def back(sh, args, io):
    if not sh.scopes and not sh.sourcing:
        io.err("%s: return: can only `return' from a function or sourced script\n" % sh.prefix())
        return 2
    sh.status = number(args[1]) & 255 if len(args) > 1 else sh.status
    raise Back


@builtin('shift')
def shift(sh, args, io):
    n = number(args[1], 1) if len(args) > 1 else 1
    if n > len(sh.args) or n < 0:
        return 1
    sh.args = sh.args[n:]


@builtin('getopts')
def getopts(sh, args, io):
    if len(args) < 3:
        io.err('getopts: usage: getopts optstring name [arg ...]\n')
        return 2
    letters, name, words = args[1], args[2], args[3:] or sh.args
    spot = max(1, number(sh.vars.get('OPTIND', '1'), 1))
    at = sh.option_at if sh.option_at[0] == spot else (spot, 1)
    word = words[spot - 1] if spot <= len(words) else ''
    if len(word) < 2 or word[0] != '-' or word == '--':
        sh.vars.update({name: '?', 'OPTIND': str(spot + (word == '--'))})
        return 1
    c = word[at[1]]
    sh.option_at = (spot, at[1] + 1)
    sh.vars.pop('OPTARG', None)
    if at[1] + 1 >= len(word):
        spot += 1
        sh.option_at = (spot, 1)
    if c not in letters or c == ':':
        io.err('%s: illegal option -- %s\n' % (sh.name, c)) if letters[:1] != ':' else sh.vars.update(OPTARG=c)
        c = '?'
    elif letters[letters.index(c) + 1:][:1] == ':':
        value = word[at[1] + 1:]
        spot = number(sh.vars.get('OPTIND', '1'), 1) + 1
        if not value:
            value, spot = words[spot - 1] if spot <= len(words) else None, spot + 1
        sh.option_at = (spot, 1)
        if value is None:
            io.err('%s: option requires an argument -- %s\n' % (sh.name, c)) if letters[:1] != ':' else sh.vars.update(OPTARG=c)
            c = '?' if letters[:1] != ':' else ':'
        else:
            sh.vars['OPTARG'] = value
    sh.vars.update({name: c, 'OPTIND': str(spot)})
    return 0


@builtin('read')
def read(sh, args, io):
    flags, names = options(args, 'pntudaN')
    if sh.live(io) and io.stdin.keys:
        from .apps import read as ask
        sh.app = ask(sh, names or ['REPLY'], str(flags.get('p', '')), 's' in flags)
        return 0
    n = number(flags.get('n', flags.get('N', 0)))
    if n:
        rest = io.stdin.text[io.stdin.pos:]
        line = re.match(r'[^\n]{0,%d}' % min(n, 9999), rest)[0] if 'n' in flags else rest[:n]
        io.stdin.pos += len(line) + (rest[len(line):len(line) + 1] == '\n' and len(line) < n)
        line = line if rest else None
    elif 'd' in flags:
        rest, end = io.stdin.text[io.stdin.pos:], str(flags['d'])[:1] or '\0'
        line = rest.partition(end)[0] + ('\n' if end in rest else '') if rest else None
        io.stdin.pos += len(rest.partition(end)[0]) + 1 if rest else 0
    else:
        line = io.stdin.line()
        while line and 'r' not in flags and line.endswith('\\\n'):
            line = line[:-2] + (io.stdin.line() or '')
    text = (line or '').removesuffix('\n')
    if 'r' not in flags:
        text = re.sub(r'\\(.)', r'\1', text)
    if 'a' in flags:
        sh.put(str(flags['a']), sh.cut(text))
    elif not names:
        sh.vars['REPLY'] = text
    else:
        bits = sh.cut(text, len(names) - 1)
        for i, name in enumerate(names):
            sh.put(name, bits[i] if i < len(bits) else '')
    return 0 if line is not None and (line.endswith('\n') or n) else 1


@builtin('mapfile', 'readarray')
def mapfile(sh, args, io):
    flags, names = options(args, 'nOsudcC')
    lines = io.stdin.all().splitlines(True)[number(flags.get('s', 0)):]
    lines = lines[:number(flags['n'])] if number(flags.get('n', 0)) else lines[:2000]
    name = (names or ['MAPFILE'])[0]
    sh.put(name, [])
    sh.arrays[name] = {i: l.removesuffix('\n') if 't' in flags else l for i, l in enumerate(lines)}


@builtin('pushd', 'popd', 'dirs')
def pushd(sh, args, io):
    home = lambda p: '~' + p[len(sh.home):] if p == sh.home or p.startswith(sh.home + '/') else p
    if args[0] != 'dirs':
        if args[0] == 'popd' and not sh.stack or args[0] == 'pushd' and len(args) < 2 and not sh.stack:
            io.err('%s: %s: %s\n' % (sh.prefix(), args[0], 'directory stack empty' if args[0] == 'popd' else 'no other directory'))
            return 1
        here, to = sh.cwd, args[1] if args[0] == 'pushd' and len(args) > 1 else sh.stack[0]
        if sh.builtins['cd'](sh, ['cd', to], io):
            return 1
        sh.stack = ([here] if args[0] == 'pushd' else []) + sh.stack[args[0] == 'popd' or len(args) < 2:][:50]
    io.out(' '.join(map(home, [sh.cwd] + sh.stack)) + '\n')


@builtin('eval')
def evaluate(sh, args, io):
    return sh.here(' '.join(args[1:]), io)


@builtin('.', 'source')
def source(sh, args, io):
    if len(args) < 2:
        io.err('%s: %s: filename argument required\n%s: usage: %s filename [arguments]\n' % (sh.prefix(), args[0], args[0], args[0]))
        return 2
    text, saved = sh.read(args[1]), sh.args
    sh.args, sh.sourcing = args[2:] or saved, sh.sourcing + 1
    try:
        return sh.here(text, io)
    except Back:
        return sh.status
    finally:
        sh.args, sh.sourcing = saved if args[2:] else sh.args, sh.sourcing - 1


@builtin('exec', 'command', 'builtin')
def prefixed(sh, args, io):
    if args[0] == 'command' and len(args) > 2 and args[1] in ('-v', '-V'):
        if args[1] == '-V':
            return kind_of(sh, ['type'] + args[2:], io)
        code = 1
        for a in args[2:]:
            if a in sh.aliases:
                io.out("alias %s='%s'\n" % (a, sh.aliases[a]))
                code = 0
            elif a in sh.funcs or a in sh.builtins or a in KEYWORDS:
                io.out(a + '\n')
                code = 0
            else:
                code = min(code, which(sh, ['command', a], io))
        return code
    rest = args[1:]
    while args[0] == 'exec' and rest and rest[0] in ('-a', '-c', '-l'):
        rest = rest[2 if rest[0] == '-a' else 1:]
    rest = rest[1:] if args[0] == 'command' and rest[:1] == ['-p'] else rest
    if not rest:
        return 0
    saved, sh.funcs = sh.funcs, {} if args[0] != 'exec' else sh.funcs
    try:
        sh.status = sh.call(rest, io) or 0
    finally:
        sh.funcs = saved
    if args[0] == 'exec' and not (sh.app or sh.next) and (not sh.tty or sh.level or sh.status < 126):
        raise Leave
    return sh.status


@builtin('type')
def kind_of(sh, args, io):
    flags, names = options(args)
    code = 0
    for a in names:
        path, kinds = sh.find(a, True), []
        if a in sh.aliases:
            kinds.append(('alias', "%s is aliased to `%s'\n" % (a, sh.aliases[a])))
        if a in KEYWORDS:
            kinds.append(('keyword', '%s is a shell keyword\n' % a))
        if a in sh.funcs:
            kinds.append(('function', '%s is a function\n%s ()\n{\n    ...\n}\n' % (a, a) if a not in sh.sources else '%s is a function\n%s\n' % (a, sh.sources[a])))
        if a in sh.builtins:
            kinds.append(('builtin', '%s is a shell builtin\n' % a))
        if path:
            kinds.append(('file', '%s is %s\n' % (a, path)))
            if 'a' in flags and path.startswith('/usr/bin/') and not sh.world.box:
                kinds.append(('file', '%s is %s\n' % (a, path[4:])))
        if not kinds:
            code = 1
            if 't' not in flags and 'p' not in flags:
                io.err('%s: type: %s: not found\n' % (sh.prefix(), a))
        for kind, text in kinds if 'a' in flags else kinds[:1]:
            io.out(kind + '\n' if 't' in flags else path + '\n' if 'p' in flags and kind == 'file' else '' if 'p' in flags else text)
    return code


@builtin('history')
def history(sh, args, io):
    if '-c' in args or '-d' in args:
        sh.history.clear()
        sh.old = []
        sh.event('hide', how=' '.join(args)[:40])
        return
    lines = past(sh) + sh.history
    n = number(next((a for a in args[1:] if a.isdigit()), 500))
    for i, line in list(enumerate(lines, 1))[-n:]:
        io.out('%5d  %s\n' % (i, line))


def past(sh):
    """What the owner of this account typed before."""
    if sh.old is None:
        node = sh.layer.raw(sh.home + '/.bash_history')
        sh.old = sh.world.co.reveal(node.text(sh), sh.ip)[0].splitlines()[-500:] if node is not None and node.kind == 'f' else []
    return sh.old


# --- [ ... ] and [[ ... ]] -------------------------------------------------------
class Bad(Exception):
    pass


FILES = {'-f': 'f', '-d': 'd', '-c': 'c', '-b': 'b', '-S': 's', '-L': 'l', '-h': 'l', '-p': 'p'}
ONE = set('-e -a -s -r -w -x -z -n -t -v -o -O -G -N -u -g -k -R'.split()) | set(FILES)
TWO = set('= == != < > -eq -ne -lt -gt -le -ge -nt -ot -ef'.split())


@builtin('test', '[')
@program('test')
def test(sh, args, io):
    words = args[1:]
    if args[0] == '[':
        if not words or words[-1] != ']':
            io.err("%s: [: missing `]'\n" % sh.prefix())
            return 2
        words = words[:-1]
    try:
        return 0 if check(sh, words) else 1
    except Bad as e:
        io.err('%s: %s: %s\n' % (sh.prefix(), args[0], e))
        return 2


def check(sh, w, depth=0):
    """The rules of "test" depend on how many words there are."""
    if depth > 20:
        return False
    if len(w) < 2:
        return bool(w and w[0])
    if len(w) == 2:
        if w[0] == '!':
            return not w[1]
        if w[0] not in ONE:
            raise Bad('%s: unary operator expected' % w[0][:60])
        return look(sh, *w)
    if len(w) == 3:
        if w[1] in TWO:
            return compare(sh, *w)
        if w[1] in ('-a', '-o'):
            return bool(w[0] and w[2]) if w[1] == '-a' else bool(w[0] or w[2])
        if w[0] == '!':
            return not check(sh, w[1:], depth + 1)
        if w[0] == '(' and w[2] == ')':
            return bool(w[1])
        raise Bad('%s: binary operator expected' % w[1][:60])
    if w[0] == '!' and len(w) == 4:
        return not check(sh, w[1:], depth + 1)
    for op, join_ in (('-o', any), ('-a', all)):
        deep = 0
        for i, x in enumerate(w):
            deep += (x == '(') - (x == ')')
            if x == op and not deep and 0 < i < len(w) - 1 and not (i == 1 and len(w) == 3):
                return join_([check(sh, w[:i], depth + 1), check(sh, w[i + 1:], depth + 1)])
    if w[0] == '(' and w[-1] == ')':
        return check(sh, w[1:-1], depth + 1)
    if w[0] == '!':
        return not check(sh, w[1:], depth + 1)
    raise Bad('too many arguments')


def look(sh, op, a):
    if op in ('-z', '-n'):
        return (a == '') == (op == '-z')
    if op == '-t':
        return sh.tty and a in ('0', '1', '2')
    if op == '-v':
        return sh.value(a) is not None or a in sh.arrays
    if op == '-o':
        return False
    link = op in ('-L', '-h')
    n = sh.layer.raw(sh.path(a, not link)) if a and sh.reach(sh.path(a, not link)) else None
    if n is not None and a[-1:] == '/' and n.kind != 'd':
        return False
    if n is None:
        return False
    if op in FILES:
        return n.kind == FILES[op]
    if op in ('-r', '-w'):
        return sh.allowed(n, 4 if op == '-r' else 2)
    return {'-x': lambda: bool(n.mode & 0o111) and sh.allowed(n, 1), '-s': lambda: n.length(sh) > 0, '-O': lambda: n.uid == sh.uid, '-G': lambda: n.gid in sh.gids, '-u': lambda: bool(n.mode & 0o4000), '-g': lambda: bool(n.mode & 0o2000), '-k': lambda: bool(n.mode & 0o1000)}.get(op, lambda: True)()


def compare(sh, a, op, b, whole=True):
    if op in ('=', '==', '!='):
        return (a == b) == (op != '!=')
    if op in ('<', '>'):
        return a < b if op == '<' else a > b
    if op in ('-nt', '-ot', '-ef'):
        p, q = sh.layer.get(a, sh.cwd), sh.layer.get(b, sh.cwd)
        return bool(p and q and p is q) if op == '-ef' else bool(p and (not q or p.mtime > q.mtime)) if op == '-nt' else bool(q and (not p or p.mtime < q.mtime))
    if whole:
        for x in (a, b):
            if not re.fullmatch(r'\s*[+-]?\d{1,18}\s*', x):
                raise Bad('%s: integer expression expected' % x[:60])
        x, y = int(a), int(b)
    else:
        x, y = sum_of(sh, a), sum_of(sh, b)
    return {'-eq': x == y, '-ne': x != y, '-lt': x < y, '-gt': x > y, '-le': x <= y, '-ge': x >= y}[op]


class Condition:
    """[[ a == b* && ( -f x || ! -d y ) ]]: the words are not cut or replaced here."""

    def __init__(self, sh, words):
        self.sh, self.words, self.at, self.dry = sh, words, 0, 0

    def sign(self):
        """The next word when it is an operator, typed without quotes."""
        w = self.words[self.at] if self.at < len(self.words) else []
        return w[0][1] if len(w) == 1 and w[0][0] in ('lit', 'sign') and (w[0][0] == 'sign' or not w[0][2]) else ''

    def either(self, deep=0):
        a = self.both(deep)
        while self.sign() == '||':
            self.at += 1
            self.dry += a
            b = self.both(deep)
            self.dry -= a
            a = a or b
        return a

    def both(self, deep):
        a = self.one(deep)
        while self.sign() == '&&':
            self.at += 1
            self.dry += not a
            b = self.one(deep)
            self.dry -= not a
            a = a and b
        return a

    def one(self, deep):
        self.sh.step()
        s = self.sign()
        if deep > 20 or self.at >= len(self.words):
            raise Abort('syntax error in conditional expression')
        if s == '!':
            self.at += 1
            return not self.one(deep + 1)
        if s == '(':
            self.at += 1
            a = self.either(deep + 1)
            self.at += 1
            return a
        first = self.words[self.at]
        self.at += 1
        more = self.at < len(self.words) and self.sign() not in ('&&', '||', ')')
        if s in ONE and more and not (self.sign() in TWO | {'=~'} and self.at + 1 < len(self.words)):
            self.at += 1
            return not self.dry and look(self.sh, s, self.sh.one(self.words[self.at - 1]))
        op = self.sign()
        if op not in TWO | {'=~'}:
            return not self.dry and self.sh.one(first) != ''
        self.at += 2
        if self.at > len(self.words):
            raise Abort('syntax error in conditional expression')
        if self.dry:
            return False
        a, right = self.sh.one(first), self.words[self.at - 1]
        if op in ('=', '==', '!='):
            return bool(shape(self.sh.pattern(right)).fullmatch(a[:4096])) == (op != '!=')
        if op == '=~':
            m = matcher(''.join(re.escape(self.sh.part(p)) if p[-1] else self.sh.part(p) for p in right)).search(a[:4096])
            self.sh.arrays['BASH_REMATCH'] = {i: t or '' for i, t in enumerate((m[0],) + m.groups())} if m else {}
            return bool(m)
        return compare(self.sh, a, op, self.sh.one(right), False)
