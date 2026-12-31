"""The tools that work on text: grep, sed, sort, cut, head and their friends.

These are the commands people use without thinking, so a small mistake is
noticed at once. tests/test_texts.py compares every one of them with the
real tool of the computer it runs on.
"""
import re

from .commands import inputs, number, options, program, walk
from .node import DiskError, Node
from .parse import unescape
from .patterns import matcher, shape, translate


def opened(sh, names, io, label, silent=False):
    """Like inputs(), but remembers in sh.status that a file was missing."""
    for name, text in inputs(sh, names, Quiet(io) if silent else io, label):
        yield name, text


class Quiet:
    def __init__(self, io):
        self.stdin, self.out = io.stdin, io.out

    def err(self, text):
        pass


@program('grep', 'egrep', 'fgrep', 'zgrep', 'rgrep')
def grep(sh, args, io):
    many, i, plain = [], 1, [args[0]]
    while i < len(args):                                         # -e and -f may come more than once
        m = re.fullmatch(r'-([a-zA-Z]*?)([ef])(.*)', args[i], re.S) if args[i][:2] != '--' else None
        if args[i] == '--':
            plain += args[i:]
            break
        if m and not re.search('[ABCm]', m[1]):
            v = m[3]
            if not v:
                i += 1
                v = args[i] if i < len(args) else ''
            try:
                many += v.split('\n') if m[2] == 'e' else sh.read(v).splitlines()
            except DiskError as e:
                io.err('grep: %s\n' % e)
                return 2
            plain += ['-' + m[1]] if m[1] else []
        else:
            plain.append('-C' + args[i][1:] if re.fullmatch(r'-\d+', args[i]) else args[i])
        i += 1
    flags, rest = options(plain, 'ABCm')
    if not many:
        if not rest:
            io.err('Usage: grep [OPTION]... PATTERNS [FILE]...\nTry \'grep --help\' for more information.\n')
            return 2
        many = rest.pop(0).split('\n')
    on = lambda short, *long: short in flags or any(x in flags for x in long)
    count_, names_, without, only, invert = on('c', 'count'), on('l', 'files-with-matches'), 'L' in flags, on('o', 'only-matching'), on('v', 'invert-match')
    if on('F', 'fixed-strings') or args[0] == 'fgrep':
        many = [re.escape(p) for p in many]
    elif not on('P', 'perl-regexp'):
        many = [translate(p, on('E', 'extended-regexp') or args[0] == 'egrep') for p in many]
    pattern = many[0] if len(many) == 1 else '|'.join('(?:%s)' % p for p in many[:50])
    if on('w', 'word-regexp'):
        pattern = r'(?<!\w)(?:%s)(?!\w)' % pattern
    if on('x', 'line-regexp'):
        pattern = '^(?:%s)$' % pattern
    case = re.I if on('i', 'ignore-case') or 'y' in flags else 0
    rx, first = matcher(pattern, case), matcher(pattern, case | re.M)
    deep = on('r', 'recursive') or 'R' in flags or args[0] == 'rgrep'
    if deep:
        here, keep = not rest, [str(v) for k, v in flags.items() if k == 'include']
        skip = str(flags.get('exclude-dir', '')).strip('/')
        found = [f for name in rest or ['.'] for f in walk(sh, name) if (sh.layer.get(f, sh.cwd) or Node('x')).kind in 'fbc' and '/dev/' not in f[:6]]
        found = [f for f in found if (not keep or any(shape(k).fullmatch(f.rsplit('/', 1)[-1]) for k in keep)) and not (skip and '/%s/' % skip in f)]
        rest = [f[2:] if here else f for f in found[:900]]
    title = (len(rest) > 1 or deep or 'H' in flags) and not on('h', 'no-filename')
    after, before = (number(flags.get(k, flags.get('C', 0))) for k in 'AB')
    most = number(flags['m'], 0) if 'm' in flags else 10 ** 9
    red = flags.get('color') == 'always' or flags.get('color') in ('auto', True) and sh.tty and io.o is sh.normal
    paint = (lambda t, code: '\x1b[%sm\x1b[K%s\x1b[m\x1b[K' % (code, t)) if red else lambda t, code: t
    hits, sh.status, old = 0, 0, sh.world.system.id in ('ubuntu20', 'debian11', 'rocky8')
    for name, text in opened(sh, rest, io, 'grep', on('s', 'no-messages')):
        name = name or '(standard input)'
        binary = '\0' in text[:3000] and not on('a', 'text')
        if binary and 'I' in flags or not invert and not first.search(text):    # one look at the whole text is much faster than one for each line
            text = ''
        lines, picked = text.splitlines(), []
        for n, line in enumerate(lines):
            if bool(rx.search(line[:2000])) != invert:
                picked.append(n)
                if len(picked) >= most or (names_ or on('q', 'quiet', 'silent')) and picked:
                    break
        hits += bool(picked) != without
        if on('q', 'quiet', 'silent'):
            if picked:
                return 0
            continue
        if names_ or without:
            if bool(picked) != without:
                io.out(paint(name, '35') + '\n')
            continue
        if count_:
            io.out('%s%d\n' % (name + ':' if title else '', len(picked)))
            continue
        if binary and picked:
            io.out('Binary file %s matches\n' % name if old else 'grep: %s: binary file matches\n' % name)
            continue

        def head(n, sign):
            return (paint(name, '35') + paint(sign, '36') if title else '') + (paint(str(n + 1), '32') + paint(sign, '36') if on('n', 'line-number') else '')
        last, chosen = -1, set(picked)
        for n in picked:
            if only:
                for m in rx.finditer(lines[n][:2000]) if not invert else ():
                    if m[0]:
                        io.out(head(n, ':') + paint(m[0], '01;31') + '\n')
                continue
            for k in range(max(last + 1, n - before), min(len(lines), n + after + 1)):
                if k > n and k in chosen:
                    break
                if (before or after) and last >= 0 and k > last + 1:
                    io.out(paint('--', '36') + '\n')
                shown = lines[k]
                if red and k in chosen and not invert:
                    shown = rx.sub(lambda m: paint(m[0], '01;31') if m[0] else '', shown[:2000]) + shown[2000:]
                io.out(head(k, ':' if k in chosen else '-') + shown + '\n')
                last = k
    return 2 if sh.status else 0 if hits else 1


# --- sed --------------------------------------------------------------------------
class Mistake(Exception):
    pass


class Script:
    """The program of sed: a list of (address, command, argument)."""

    def __init__(self, text, extended):
        self.text, self.i, self.extended = text, 0, extended
        self.todo, self.labels, stack = [], {}, []
        while True:
            self.skip(' \t\n;')
            if self.i >= len(self.text):
                break
            one, two = self.address(), None
            self.skip(' \t')
            if one and self.peek() == ',':
                self.i += 1
                self.skip(' \t')
                two = self.address(True)
                if not two:
                    raise Mistake("unexpected `,'")
            self.skip(' \t')
            no = self.peek() == '!'
            if no:
                self.i += 1
                self.skip(' \t!')
            c = self.peek()
            self.i += 1
            if not c or c in ';\n':
                raise Mistake('missing command')
            if c == '}':
                if not stack:
                    raise Mistake("unexpected `}'")
                self.todo[stack.pop()][3] = len(self.todo)
                continue
            what = None
            if c == '{':
                stack.append(len(self.todo))
            elif c == 's':
                what = self.swap()
            elif c == 'y':
                d = self.peek()
                self.i += 1
                a, b = unescape(self.until(d)), unescape(self.until(d))
                if len(a) != len(b):
                    raise Mistake("strings for `y' command are different lengths")
                what = str.maketrans(a, b)
            elif c in 'aic':
                self.skip(' \t')
                if self.text[self.i:self.i + 1] == '\\':
                    self.i += 1
                    self.skip(' \t')
                    self.i += self.peek() == '\n'
                m = re.compile(r'(?:[^\\\n]|\\.|\\\n)*', re.S).match(self.text, self.i)
                self.i, what = m.end(), re.sub(r'\\(.)', r'\1', m[0], flags=re.S) + '\n'
                if what == '\n':
                    raise Mistake("expected \\ after `a', `c' or `i'")
            elif c in ':btTrwRW':
                self.skip(' \t')
                m = re.compile(r'[^\n;}]*' if c in 'btT' else r'[^\n]*' if c in 'rwRW' else r'[^\n;]*').match(self.text, self.i)
                self.i, what = m.end(), m[0].strip()
                if c == ':':
                    self.labels[what] = len(self.todo)
                    continue
            elif c in 'qQlL':
                self.skip(' \t')
                m = re.compile(r'\d*').match(self.text, self.i)
                self.i, what = m.end(), number(m[0])
            elif c not in 'dDpPnNgGhHx=zF':
                raise Mistake("unknown command: `%s'" % c)
            else:
                self.skip(' \t')
                if self.peek() not in ('', ';', '\n', '}', '#'):
                    raise Mistake('extra characters after command')
            self.todo.append([(one, two, no), c, what, 0, False, 0])
            if len(self.todo) > 200:
                raise Mistake('too many commands')
        if stack:
            raise Mistake("unmatched `{'")

    def peek(self):
        return self.text[self.i:self.i + 1]

    def skip(self, chars):
        while self.peek() and self.peek() in chars:
            self.i += 1
        if self.peek() == '#' and '\n' in chars:
            self.i = (self.text.find('\n', self.i) + 1) or len(self.text)
            self.skip(chars)

    def until(self, end):
        out = ''
        while self.i < len(self.text):
            c = self.text[self.i]
            if c == end:
                self.i += 1
                return out
            if c == '\\' and self.text[self.i + 1:self.i + 2] == end:
                out, self.i = out + (end if end not in '|&(){}+?.*' else '\\' + end if end == '&' else end), self.i + 2
                continue
            if c == '\\':
                out, self.i = out + self.text[self.i:self.i + 2], self.i + 2
                continue
            if c == '[' and end not in '[]':
                m = re.compile(r'\[\^?\]?(?:\[:\w+:\]|[^\]\n])*\]').match(self.text, self.i)
                if m and end in m[0]:
                    out, self.i = out + m[0], m.end()
                    continue
            out, self.i = out + c, self.i + 1
        raise Mistake('unterminated address regex' if end == '/' else "unterminated `s' command")

    def address(self, second=False):
        m = re.compile(r'(\d+)(?:~(\d+))?|\$|([+~])(\d+)' if second else r'(\d+)(?:~(\d+))?|\$').match(self.text, self.i)
        if m:
            self.i = m.end()
            return ('$',) if m[0] == '$' else ('n', int(m[1][:9]), int(m[2][:9]) if m[2] else None) if m[1] else (m[3], int(m[4][:9]))
        c = self.peek()
        if c == '/' or c == '\\' and self.text[self.i + 1:self.i + 2]:
            self.i += 1 + (c == '\\')
            rx = self.until(self.text[self.i - 1])
            flag = self.peek() == 'I'
            self.i += flag
            return 're', matcher(translate(rx, self.extended), re.I if flag else 0)
        return None

    def swap(self):
        d = self.peek()
        self.i += 1
        if not d or d == '\n':
            raise Mistake("unterminated `s' command")
        try:
            old, new = self.until(d), self.until(d)
        except Mistake:
            raise Mistake("unterminated `s' command") from None
        m = re.compile(r'[gpIiMme0-9]*').match(self.text, self.i)
        self.i = m.end()
        self.skip(' \t')
        if self.peek() not in ('', ';', '\n', '}', '#', 'w'):
            raise Mistake("unknown option to `s'")
        nth = re.sub(r'\D', '', m[0])
        rx = matcher(translate(old, self.extended), (re.I if 'i' in m[0].lower() else 0) | (re.M if 'm' in m[0].lower() else 0))
        if any(int(n) > rx.groups for n in re.findall(r'(?<!\\)\\([1-9])', new)):
            raise Mistake("invalid reference \\%s on `s' command's RHS" % re.findall(r'\\([1-9])', new)[-1])
        return rx, new, 'g' in m[0], int(nth[:4]) if nth else 1, 'p' in m[0]


def fill(new, m):
    """The right side of s///: &, \\1, \\n, \\U...\\E"""
    out, mode = [], None
    for x in re.finditer(r'\\([1-9])|(&)|\\([ULElu])|\\(.)|([^\\&]+)|(\\)$', new, re.S):
        if x[3]:
            mode = None if x[3] == 'E' else x[3]
            continue
        t = (m[int(x[1])] or '') if x[1] else m[0] if x[2] else {'n': '\n', 't': '\t'}.get(x[4], x[4]) if x[4] else x[5] or ''
        if mode in ('U', 'L'):
            t = t.upper() if mode == 'U' else t.lower()
        elif mode and t:
            t, mode = (t[0].upper() if mode == 'u' else t[0].lower()) + t[1:], None
        out.append(t)
    return ''.join(out)


def edit(sh, script, text, silent, out):
    """Run the script over every line. Returns the exit code."""
    lines, tail, at, held = text.split('\n'), '', 0, ''
    ends = lines[-1] == ''
    if ends:
        lines.pop()
    total, queue, todo = len(lines), [], script.todo
    say = lambda t: out(t + ('\n' if at < total or ends else ''))

    def fits(k, space):
        (one, two, no), state = todo[k][0], todo[k]
        if one is None:
            return not no

        def hit(a, later=False):
            if a[0] == 'n':
                return at == a[1] if a[2] is None else at >= a[1] and (at - a[1]) % max(1, a[2]) == 0
            return at == total if a[0] == '$' else bool(a[1].search(space))
        if two is None:
            return hit(one) != no
        if state[4]:
            yes, end = True, (two[1] <= at if two[0] == 'n' else at >= state[5] if two[0] in '+~' else hit(two))
            state[4] = not end
        else:
            yes = hit(one)
            if yes:
                state[5] = at + two[1] if two[0] == '+' else -(-at // max(1, two[1])) * two[1] if two[0] == '~' else 0
                state[4] = not (two[0] == 'n' and two[1] <= at or two[0] in '+~' and state[5] <= at or two[0] == '$' and at == total)
        return yes != no
    space, fresh = '', True
    while at < total or not fresh:
        if fresh:
            space, at = lines[at], at + 1
        fresh, k, changed, gone = True, 0, False, False
        while k < len(todo):
            sh.step() if k == 0 else None
            _, c, what, jump, _, _ = todo[k]
            if not fits(k, space):
                k = jump if c == '{' else k + 1
                continue
            k += 1
            if c == 's':
                rx, new, every, nth, show = what
                seen = [0]

                def one(m):
                    seen[0] += 1
                    return fill(new, m) if seen[0] == nth or every and seen[0] > nth else m[0]
                done = rx.sub(one, space[:100000], count=0 if every else nth)
                if seen[0] >= nth:
                    space, changed = done, True
                    if show:
                        say(space)
            elif c == 'd':
                gone = True
                break
            elif c == 'D':
                gone = True
                if '\n' in space:
                    space, fresh = space.partition('\n')[2], False
                break
            elif c == 'p':
                say(space)
            elif c == 'P':
                out(space.partition('\n')[0] + '\n')
            elif c == '=':
                out('%d\n' % at)
            elif c == 'y':
                space = space.translate(what)
            elif c == 'a':
                queue.append(what)
            elif c == 'i':
                out(what)
            elif c == 'c':
                gone = True
                if not todo[k - 1][0][1] or not todo[k - 1][4]:
                    out(what)
                break
            elif c in 'nN':
                if at >= total:
                    if c == 'n' or True:
                        if not silent:
                            say(space)
                        for q in queue:
                            out(q)
                        return 0
                if c == 'n':
                    if not silent:
                        say(space)
                    for q in queue:
                        out(q)
                    queue.clear()
                    space = lines[at]
                else:
                    space = (space + '\n' + lines[at])[-200000:]
                at += 1
            elif c == 'g':
                space = held
            elif c == 'G':
                space = (space + '\n' + held)[:200000]
            elif c == 'h':
                held = space
            elif c == 'H':
                held = (held + '\n' + space)[:200000]
            elif c == 'x':
                space, held = held, space
            elif c == 'z':
                space = ''
            elif c == 'r':
                try:
                    queue.append(sh.read(what))
                except DiskError:
                    pass
            elif c == 'w':
                if what in ('/dev/stdout', '-'):
                    say(space)
                else:
                    sh.store(sh.path(what), space + '\n', at > 1)
            elif c == 'l':
                out(space.replace('\\', '\\\\').replace('\t', '\\t') + '$\n')
            elif c in 'bT' and not (c == 'T' and changed) or c == 't' and changed:
                sh.step()
                changed = False
                if what and what not in script.labels:
                    raise Mistake("can't find label for jump to `%s'" % what)
                k = script.labels[what] if what else len(todo)
            elif c in 'qQ':
                if c == 'q' and not silent:
                    say(space)
                for q in queue:
                    out(q)
                return what
        if not gone and not silent:
            say(space)
        for q in queue:
            out(q)
        queue.clear()
    return 0


@program('sed')
def sed(sh, args, io):
    code, names, i, silent, extended, inside, back = [], [], 1, False, False, False, ''
    while i < len(args):
        a = args[i]
        i += 1
        if a in ('-n', '--quiet', '--silent'):
            silent = True
        elif a in ('--expression', '--file') or a.startswith(('--expression=', '--file=')) or re.fullmatch(r'-[nErsiz]*[ef].*', a, re.S):
            m = re.fullmatch(r'--(e|f)\w+=?(.*)|-([nErsiz]*)([ef])(.*)', a, re.S)
            v, kind = (m[2], m[1]) if m[1] else (m[5], m[4])
            silent, extended, inside = silent or 'n' in (m[3] or ''), extended or bool(re.search('[Er]', m[3] or '')), inside or 'i' in (m[3] or '')
            if not v:
                v = args[i] if i < len(args) else ''
                i += 1
            try:
                code.append(v if kind == 'e' else sh.read(v))
            except DiskError as e:
                io.err("sed: couldn't open file %s\n" % e)
                return 1
        elif a == '-i' or a.startswith(('-i', '--in-place')):
            inside, back = True, a.partition('=')[2] if a[1] == '-' else a[2:]
        elif re.fullmatch(r'-[nErsuz]+i?', a) or a in ('--regexp-extended', '--posix', '--debug'):
            silent, extended, inside = silent or 'n' in a and a[1] != '-', extended or bool(re.search('[Er]', a[1:])), inside or a[-1] == 'i'
        elif a[:1] == '-' and len(a) > 1 and a != '--':
            io.err("sed: invalid option -- '%s'\nUsage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n" % a.lstrip('-')[:1])
            return 1
        elif a != '--':
            names.append(a)
    if not code:
        if not names:
            io.err('Usage: sed [OPTION]... {script-only-if-no-other-script} [input-file]...\n')
            return 1
        code.append(names.pop(0))
    text = '\n'.join(code)[:20000]
    sh.status = 0
    try:
        if not inside:
            whole = ''.join(t for _, t in ((n, t) for n, t in inputs(sh, names, io, 'sed')))
            return edit(sh, Script(text, extended), whole, silent, io.out) or (2 if sh.status else 0)
        for name in names:
            script, parts = Script(text, extended), []
            try:
                old = sh.read(name)
            except DiskError as e:
                io.err("sed: can't read %s\n" % e)
                sh.status = 4
                continue
            if back:
                sh.store(sh.path(name + back if '*' not in back else back.replace('*', name)), old)
            edit(sh, script, old, silent, parts.append)
            sh.store(sh.path(name), ''.join(parts))
        return sh.status
    except Mistake as e:
        io.err('sed: -e expression #1, char %d: %s\n' % (min(len(text), max(1, len(text))), e))
        return 1


# --- sort and its friends -----------------------------------------------------------
UNITS = {'': 0, 'K': 1, 'k': 1, 'M': 2, 'G': 3, 'T': 4, 'P': 5}


def value(text, kind):
    if kind == 'V':
        return [(0, int(x), '') if x.isdigit() else (1, 0, x) for x in re.findall(r'\d{1,18}|\D+', text)]
    if kind == 'M':
        return ('JAN FEB MAR APR MAY JUN JUL AUG SEP OCT NOV DEC'.split() + [text.strip()[:3].upper()]).index(text.strip()[:3].upper()) % 12 + 1 if text.strip()[:3].upper() in 'JAN FEB MAR APR MAY JUN JUL AUG SEP OCT NOV DEC' and text.strip() else 0
    m = re.match(r'\s*(-?\d*\.?\d*)([KkMGTP]?)', text)
    try:
        n = float(m[1][:40])
    except ValueError:
        n = 0.0
    if kind == 'h':
        return (0 if not n else 1 if n > 0 else -1) * (UNITS[m[2]] + 1), n
    return n


@program('sort')
def sort(sh, args, io):
    keys, plain, i = [], [args[0]], 1
    while i < len(args):
        m = re.fullmatch(r'(-[a-zA-Z]*?)k(.*)', args[i]) if args[i][:2] != '--' and args[i] != '-' else None
        if m and not re.search('[toST]', m[1]):
            spec = m[2]
            if not spec:
                i += 1
                spec = args[i] if i < len(args) else ''
            k = re.fullmatch(r'(\d{1,4})(?:\.(\d{1,4}))?([bdfghiMnRrV]*)(?:,(\d{1,4})(?:\.(\d{1,4}))?([bdfghiMnRrV]*))?', spec)
            if not k or k[1] == '0':
                io.err('sort: field number is zero: invalid field specification ‘%s’\n' % spec[:40] if k else 'sort: invalid number at field start: invalid count at start of ‘%s’\n' % spec[:40])
                return 2
            keys.append((int(k[1]), int(k[2] or 1), int(k[4]) if k[4] else None, int(k[5] or 0), k[3] + (k[6] or '')))
            plain += [m[1]] if len(m[1]) > 1 else []
        else:
            plain.append(args[i])
        i += 1
    flags, names = options(plain, 'toST')
    all_ = ''.join(x for x in flags if len(x) == 1 and flags[x] is True) + ''.join(c for k, c in (('reverse', 'r'), ('numeric-sort', 'n'), ('unique', 'u'), ('human-numeric-sort', 'h'), ('version-sort', 'V')) if k in flags)
    sh.status = 0
    lines = [l for _, t in inputs(sh, names, io, 'sort') for l in t.splitlines()]
    sep = unescape(str(flags['t']))[:1] if 't' in flags else None

    def pick(line, key):
        a, ac, b, bc, _ = key
        parts = line.split(sep) if sep else re.findall(r'\s*\S+|\s+$', line)
        if sep and len(parts) >= a:
            start = sum(len(x) + 1 for x in parts[:a - 1])
            end = len(line) if b is None else sum(len(x) + 1 for x in parts[:b - 1]) + (bc or len(parts[b - 1])) if len(parts) >= b else len(line)
            return line[start + ac - 1:end]
        if sep or len(parts) < a:
            return ''
        text = ''.join(parts[a - 1:]) if b is None else ''.join(parts[a - 1:b])
        return text[ac - 1:] if ac == 1 else text.lstrip()[ac - 1:]

    def look(text, how):
        if 'b' in how:
            text = text.lstrip()
        kind = next((c for c in 'nghVM' if c in how), None)
        return value(text, kind) if kind else text.upper() if 'f' in how else text
    if 'c' in all_:
        for k, (a, b) in enumerate(zip(lines, lines[1:]), 2):
            if look(a, all_) > look(b, all_):
                io.err('sort: %s:%d: disorder: %s\n' % (names[0] if names else '-', k, b))
                return 1
        return 0
    rules = [(lambda l, k=k, how=k[4] or all_: look(pick(l, k), how), 'r' in (k[4] or all_)) for k in keys] or [(lambda l: look(l, all_), 'r' in all_)]
    if 's' not in all_ and 'u' not in all_:
        lines.sort(reverse='r' in all_)                          # equal ones: the whole line decides
    for key, back in reversed(rules):
        lines.sort(key=key, reverse=back)
    if 'R' in all_:
        sh.world.rng.shuffle(lines)
    if 'u' in all_:
        kept, last = [], None
        for l in lines:
            mark = [key(l) for key, _ in rules]
            if mark != last:
                kept.append(l)
            last = mark
        lines = kept
    text = ''.join(l + '\n' for l in lines)
    if 'o' in flags:
        sh.store(sh.path(str(flags['o'])), text)
    else:
        io.out(text)
    return 2 if sh.status else 0


@program('uniq')
def uniq(sh, args, io):
    flags, names = options(args, 'fsw')
    look = lambda l: l
    if 'f' in flags:
        look = lambda l: re.sub(r'^(\s*\S+){0,%d}' % min(50, number(flags['f'])), '', l)
    if 's' in flags or 'w' in flags:
        a, w = number(flags.get('s', 0)), number(flags.get('w', 10 ** 6))
        look = lambda l, before=look: before(l)[a:a + w]
    last_, mark, n, out, sh.status = None, None, 0, [], 0

    def close():
        if last_ is not None and not ('d' in flags and n < 2 or 'u' in flags and n > 1):
            out.append(('%7d ' % n if 'c' in flags else '') + last_ + '\n')
    for line in [l for _, t in inputs(sh, names[:1], io, 'uniq') for l in t.splitlines()]:
        now = look(line).lower() if 'i' in flags else look(line)
        if last_ is not None and now == mark:
            n += 1
            continue
        close()
        last_, mark, n = line, now, 1
    close()
    if len(names) > 1:
        sh.store(sh.path(names[1]), ''.join(out))
    else:
        io.out(''.join(out))
    return sh.status


@program('head', 'tail')
def head(sh, args, io):
    what = args[0]
    args = [what] + ['-n' + a[1:] if re.fullmatch(r'-\d+', a) and args[k] not in ('-n', '-c') else '-n' + a[8:] if a.startswith('--lines=') else '-c' + a[8:] if a.startswith('--bytes=') else a for k, a in enumerate(args[1:])]
    flags, names = options(args, 'nc')
    sh.status = 0
    if what == 'tail' and ('f' in flags or 'F' in flags or 'follow' in flags) and names and sh.live(io):
        from .apps import follow
        lines = sh.read(names[-1]).splitlines(True)[-abs(number(flags.get('n', 10), 10)):]
        sh.app = follow(sh, ''.join(lines), lambda: sh.read(names[-1]))
        return 0
    raw = str(flags.get('c', flags.get('n', 10)))
    m = re.fullmatch(r'([-+]?)(\d{1,12})([bkKMG]?)B?', raw)
    if not m:
        io.err('%s: invalid number of %s: ‘%s’\n' % (what, 'bytes' if 'c' in flags else 'lines', raw[:40]))
        return 1
    n, shown = int(m[2]) * {'b': 512, 'k': 1000, 'K': 1024, 'M': 1 << 20, 'G': 1 << 30}.get(m[3], 1), 0
    for name, text in inputs(sh, names, io, what):
        if (len(names) > 1 or 'v' in flags) and 'q' not in flags:
            io.out('%s==> %s <==\n' % ('\n' if shown else '', name))
        shown += 1
        if 'c' in flags:
            items = text.encode('utf-8', 'surrogateescape')
            join = lambda x: x.decode('utf-8', 'surrogateescape')
        else:
            items, join = text.splitlines(True), ''.join
        if what == 'head':
            io.out(join(items[:n] if m[1] != '-' else items[:max(0, len(items) - n)]))
        else:
            io.out(join(items[max(0, n - 1):] if m[1] == '+' else items[len(items) - min(n, len(items)):]))
    return sh.status


@program('wc')
def wc(sh, args, io):
    flags, names = options(args)
    sh.status = 0
    want = [k for k, more in (('l', 'lines'), ('w', 'words'), ('m', 'chars'), ('c', 'bytes'), ('L', 'max-line-length')) if k in flags or more in flags] or ['l', 'w', 'c']
    rows, total = [], dict.fromkeys('lwmcL', 0)
    for name, text in inputs(sh, names, io, 'wc'):
        size = len(text.encode('utf-8', 'surrogateescape'))
        node = sh.layer.get(name, sh.cwd) if name and name != '-' else io.stdin.node
        if node is not None and node.kind == 'f' and (node.size or 0) > size:      # we keep only the start of it
            size = node.size
        row = {'l': text.count('\n'), 'w': len(text.split()), 'm': len(text), 'c': size, 'L': max(map(len, text.splitlines()), default=0)}
        rows.append((row, name))
        for k in row:
            total[k] = max(total[k], row[k]) if k == 'L' else total[k] + row[k]
    if len(names) > 1:
        rows.append((total, 'total'))
    wide = len(str(total['c'])) if names and (len(want) > 1 or len(names) > 1) else 7 if len(want) > 1 else 1
    io.out(''.join(' '.join(['%*d' % (wide, row[k]) for k in want] + ([name] if name else [])) + '\n' for row, name in rows))
    return sh.status


@program('cut')
def cut(sh, args, io):
    flags, names = options(args, 'dfcb')
    by = next((k for k in 'fcb' if k in flags), None)
    if not by:
        io.err("cut: you must specify a list of bytes, characters, or fields\nTry 'cut --help' for more information.\n")
        return 1
    ranges = []
    for bit in str(flags[by]).split(',')[:50]:
        m = re.fullmatch(r'(\d{0,6})(-?)(\d{0,6})', bit)
        if not m or not (m[1] or m[3]):
            io.err("cut: invalid %s ‘%s’\nTry 'cut --help' for more information.\n" % ('field value' if by == 'f' else 'byte or character position', bit[:30]))
            return 1
        ranges.append((int(m[1] or 1), int(m[3]) if m[3] else 10 ** 6 if m[2] else int(m[1])))
    keep = lambda i: any(a <= i <= b for a, b in ranges) != ('complement' in flags)
    d = str(flags.get('d', '\t'))[:1] or '\0'
    glue = unescape(str(flags.get('output-delimiter', d)))
    sh.status, out = 0, []
    for _, text in inputs(sh, names, io, 'cut'):
        for line in text.splitlines():
            if by != 'f':
                out.append(''.join(x for i, x in enumerate(line, 1) if keep(i)))
            elif d in line:
                out.append(glue.join(x for i, x in enumerate(line.split(d), 1) if keep(i)))
            elif 's' not in flags:
                out.append(line)
    io.out(''.join(l + '\n' for l in out))
    return sh.status


SETS = {'space': ' \t\n\r\x0b\x0c', 'upper': 'A-Z', 'lower': 'a-z', 'digit': '0-9', 'alpha': 'A-Za-z', 'alnum': '0-9A-Za-z', 'punct': '!-/:-@[-`{-~', 'blank': ' \t', 'cntrl': '\x01-\x1f\x7f', 'print': ' -~', 'graph': '!-~', 'xdigit': '0-9A-Fa-f'}


@program('tr')
def tr(sh, args, io):
    flags, sets = options(args)
    if not sets or len(sets) < 2 and not ('d' in flags or 's' in flags):
        io.err("tr: missing operand%s\nTry 'tr --help' for more information.\n" % (' after ‘%s’' % sets[0][:40] if sets else ''))
        return 1

    def full(s):
        s = re.sub(r'\[:(\w+):\]', lambda m: SETS.get(m[1], ''), unescape(s[:300]))
        return re.sub(r'(.)-(.)', lambda m: ''.join(map(chr, range(ord(m[1]), min(ord(m[2]), ord(m[1]) + 300) + 1))), s, flags=re.S)
    a, b, text = full(sets[0]), full(sets[1]) if len(sets) > 1 else '', io.stdin.all()
    other = 'c' in flags or 'C' in flags or 'complement' in flags
    mine = set(a)
    if 'd' in flags or 'delete' in flags:
        text = ''.join(c for c in text if (c in mine) == other)
        a, other = b, False
    elif b:
        if other:
            text = ''.join(c if c in mine else b[-1] for c in text)
        else:
            text = text.translate({ord(c): b[min(i, len(b) - 1)] for i, c in reversed(list(enumerate(a)))} if 't' not in flags else {ord(c): d for c, d in zip(a, b)})
        a, other = b, False
    if 's' in flags or 'squeeze-repeats' in flags:
        mine, out = set(a), []
        for c in text:
            if not (out and c == out[-1] and (c in mine) != other):
                out.append(c)
        text = ''.join(out)
    io.out(text)


@program('rev', 'tac')
def rev(sh, args, io):
    sh.status = 0
    for _, text in inputs(sh, [a for a in args[1:] if a[:1] != '-' or a == '-'], io, args[0]):
        lines = text.splitlines()
        io.out(''.join(l + '\n' for l in ([l[::-1] for l in lines] if args[0] == 'rev' else lines[::-1])))
    return sh.status


@program('tee')
def tee(sh, args, io):
    flags, names = options(args)
    text = io.stdin.all()
    for n in names:
        sh.store(sh.path(n), text, 'a' in flags)
    io.out(text)


@program('nl')
def nl(sh, args, io):
    flags, names = options(args, 'bnwsvihfld')
    sh.status = 0
    n, wide, gap = number(flags.get('v', 1), 1), min(40, number(flags.get('w', 6), 6)), unescape(str(flags.get('s', '\t')))
    step, how, out = number(flags.get('i', 1), 1), str(flags.get('b', 't')), []
    for _, text in inputs(sh, names, io, 'nl'):
        for line in text.splitlines():
            if how[:1] == 'a' or how[:1] == 't' and line:
                num = str(n).zfill(wide) if flags.get('n') == 'rz' else str(n).ljust(wide) if flags.get('n') == 'ln' else str(n).rjust(wide)
                out.append(num + gap + line + '\n')
                n += step
            else:
                out.append(' ' * (wide + len(gap)) + line + '\n')
    io.out(''.join(out))
    return sh.status


@program('paste')
def paste(sh, args, io):
    flags, names = options(args, 'd')
    marks = unescape(str(flags.get('d', '\t'))) or '\0'
    mark = lambda i: marks[i % len(marks)].replace('\0', '')
    files = [t.splitlines() for _, t in inputs(sh, names, io, 'paste')]
    if 's' in flags:
        io.out(''.join(''.join(x + (mark(i) if i < len(f) - 1 else '') for i, x in enumerate(f)) + '\n' for f in files))
        return
    if names.count('-') > 1:                                     # "paste - - -" takes turns
        whole = max(files, key=len, default=[])
        files = [whole[i::len(names)] for i in range(len(names))]
    for k in range(max(map(len, files), default=0)):
        io.out(''.join((f[k] if k < len(f) else '') + (mark(i) if i < len(files) - 1 else '') for i, f in enumerate(files)) + '\n')


@program('fold', 'fmt')
def fold(sh, args, io):
    args = [args[0]] + ['-w' + a[1:] if re.fullmatch(r'-\d+', a) else a for a in args[1:]]
    flags, names = options(args, 'w')
    wide = max(1, number(flags.get('w', 80 if args[0] == 'fold' else 75), 80))
    for _, text in inputs(sh, names, io, args[0]):
        for line in text.splitlines():
            while len(line) > wide:
                cut_ = line.rfind(' ', 0, wide) + 1 if 's' in flags or args[0] == 'fmt' else 0
                cut_ = cut_ or wide
                io.out(line[:cut_].rstrip(' ' if args[0] == 'fmt' else '') + '\n')
                line = line[cut_:]
            io.out(line + '\n')


@program('comm')
def comm(sh, args, io):
    flags, names = options(args)
    if len(names) < 2:
        io.err("comm: missing operand%s\nTry 'comm --help' for more information.\n" % (' after ‘%s’' % names[0] if names else ''))
        return 1
    texts = [t.splitlines() for _, t in inputs(sh, names[:2], io, 'comm')]
    if len(texts) < 2:
        return 1
    a, b = texts
    i = j = 0
    while i < len(a) or j < len(b):
        k = 1 if j >= len(b) or i < len(a) and a[i] < b[j] else 2 if i >= len(a) or b[j] < a[i] else 3
        if str(k) not in flags:
            io.out('\t' * sum(str(x) not in flags for x in range(1, k)) + (a[i] if k != 2 else b[j]) + '\n')
        i, j = i + (k != 2), j + (k != 1)


@program('join')
def join_(sh, args, io):
    flags, names = options(args, 't12o')
    if len(names) < 2:
        io.err("join: missing operand\nTry 'join --help' for more information.\n")
        return 1
    sep = str(flags['t'])[:1] if 't' in flags else None
    rows = [[l.split(sep) for l in t.splitlines()] for _, t in inputs(sh, names[:2], io, 'join')]
    if len(rows) < 2:
        return 1
    ka, kb = number(flags.get('1', 1), 1) - 1, number(flags.get('2', 1), 1) - 1
    table = {}
    for r in rows[1]:
        table.setdefault((r[kb:kb + 1] or [''])[0], []).append(r[:kb] + r[kb + 1:])
    for r in rows[0][:3000]:
        key = (r[ka:ka + 1] or [''])[0]
        for other in table.get(key, [])[:100]:
            io.out((sep or ' ').join([key] + r[:ka] + r[ka + 1:] + other) + '\n')


@program('column')
def column(sh, args, io):
    """Only what people use: "column -t", with -s and -o."""
    flags, rest = options(args, 'soNc')
    rows = [r for r in ''.join(t for _, t in inputs(sh, rest, io, 'column')).splitlines() if r.strip()]
    if 't' not in flags:
        wide = max(map(len, rows), default=0) // 8 * 8 + 8
        tall = -(-len(rows) // max(1, 80 // wide))
        rows = [''.join(x.ljust(wide) for x in rows[k::tall]).rstrip() for k in range(tall)]
    else:
        cells = [(re.split('[' + re.escape(str(flags['s'])) + ']', r) if 's' in flags else r.split())[:200] for r in rows]
        wide = [max(len(c[k]) for c in cells if k < len(c)) for k in range(max(map(len, cells), default=0))]
        rows = [str(flags.get('o', '  ')).join(x.ljust(wide[k]) if k < len(c) - 1 else x for k, x in enumerate(c)) for c in cells]
    io.out(''.join(r + '\n' for r in rows))


@program('shuf')
def shuf(sh, args, io):
    flags, names = options(args, 'nieo')
    if 'i' in flags and (m := re.fullmatch(r'(\d{1,9})-(\d{1,9})', str(flags['i']))):
        lines = [str(n) for n in range(int(m[1]), min(int(m[2]), int(m[1]) + 5000) + 1)]
    else:
        lines = [flags['e']] + names if 'e' in flags else [l for _, t in inputs(sh, names, io, 'shuf') for l in t.splitlines()]
    sh.world.rng.shuffle(lines)
    io.out(''.join(l + '\n' for l in lines[:number(flags.get('n', 10 ** 6))]))


# --- numbers --------------------------------------------------------------------------
@program('seq')
def seq(sh, args, io):
    gap, wide, form, rest, i = '\n', False, None, [], 1
    while i < len(args):
        a = args[i]
        if a[:2] in ('-s', '-f') and len(a) >= 2:
            v = a[2:]
            if not v:
                i += 1
                v = args[i] if i < len(args) else ''
            gap, form = (unescape(v), form) if a[1] == 's' else (gap, v)
        elif a in ('-w', '--equal-width'):
            wide = True
        else:
            rest.append(a)
        i += 1
    for a in rest:
        if not re.fullmatch(r'[-+]?(\d{1,12}(\.\d{0,8})?|\.\d{1,8})', a):
            io.err("seq: invalid floating point argument: ‘%s’\nTry 'seq --help' for more information.\n" % a[:40])
            return 1
    if not rest:
        io.err("seq: missing operand\nTry 'seq --help' for more information.\n")
        return 1
    places = max(len(a.partition('.')[2]) for a in rest[:2] if len(rest) > 1 or a) if len(rest) > 1 else len(rest[0].partition('.')[2])
    scale = 10 ** places
    n = [round(float(a) * scale) for a in rest[:3]]
    a, step, b = (scale, scale, n[0]) if len(n) == 1 else (n[0], scale, n[1]) if len(n) == 2 else n
    if not step:
        io.err('seq: invalid Zero increment value: ‘%s’\n' % rest[1])
        return 1
    items = ['%.*f' % (places, x / scale) for x in range(a, b + (1 if step > 0 else -1), step)[:20000]]
    if form:
        items = [re.sub(r'%(0?\d{0,2}(?:\.\d{1,2})?)([gfe])', lambda m: ('%' + m[1] + m[2]) % float(x), form[:100]) for x in items]
    if wide and items:
        most = max(map(len, items))
        items = [('-' + x[1:].zfill(most - 1)) if x[0] == '-' else x.zfill(most) for x in items]
    io.out(gap.join(items) + '\n' if items else '')


@program('factor')
def factor(sh, args, io):
    code = 0
    for word in args[1:] or io.stdin.all().split()[:50]:
        if not word.isdigit() or len(word) > 12:
            io.err('factor: ‘%s’ is not a valid positive integer\n' % word[:40])
            code = 1
            continue
        n, d, out = int(word), 2, []
        while d * d <= n and d < 300000:
            while n % d == 0:
                out.append(str(d))
                n //= d
            d += 1 + (d > 2)
        io.out('%s: %s\n' % (word, ' '.join(out + [str(n)] * (n > 1))) if int(word) > 1 else word + ':\n')
    return code


@program('numfmt')
def numfmt(sh, args, io):
    flags, rest = options(args)
    to, back = str(flags.get('to', '')), str(flags.get('from', ''))
    for word in rest or io.stdin.all().split()[:500]:
        m = re.fullmatch(r'(-?\d{1,18}(?:\.\d{1,6})?)([KMGTPE]?)i?', word)
        if not m:
            io.err('numfmt: invalid number: ‘%s’\n' % word[:40])
            return 2
        step = 1000 if (back or to) == 'si' else 1024
        n = float(m[1]) * step ** ' KMGTPE'.index(m[2] or ' ')
        step, i = 1000 if to == 'si' else 1024, 0
        while to and abs(n) >= step and i < 6:
            n, i = n / step, i + 1
        up = lambda x, p: -(-x * 10 ** p // 1) / 10 ** p
        io.out(('%.1f' % up(n, 1) if i and up(n, 1) < 10 else '%d' % up(n, 0)) + (' KMGTPE'[i].strip() + 'i' * (to == 'iec-i' and i > 0)) + '\n')


@program('cal', 'ncal', on='ubuntu20 redhat')
def cal(sh, args, io):
    import calendar
    import time
    now, rest = time.gmtime(sh.now()), [number(a) for a in args[1:] if a.isdigit()]
    month, year = (rest[0], rest[1]) if len(rest) > 1 else (None, rest[0]) if rest else (now.tm_mon, now.tm_year)
    if not 1 <= year <= 9999 or month is not None and not 1 <= month <= 12:
        io.err('cal: %s is neither a month number (1..12) nor a name\n' % args[1][:20])
        return 1
    book = calendar.TextCalendar(6)
    if month is None:
        io.out(book.formatyear(year, 2, 1, 2, 3))
        return 0
    lines = book.formatmonth(year, month).splitlines()
    today = ' %d ' % now.tm_mday if (month, year) == (now.tm_mon, now.tm_year) and sh.tty and io.o is sh.normal else None
    lines = [('%s %d' % (calendar.month_name[month], year)).center(20).rstrip()] + lines[1:]
    io.out(''.join((l if not today or i < 2 else (' ' + l + ' ').replace(today, ' \x1b[7m%2d\x1b[27m ' % now.tm_mday, 1)[1:-1] if today in ' ' + l + ' ' else l).ljust(20) + '  \n' for i, l in enumerate(lines + [''] * (8 - len(lines)))))


class Bad(Exception):
    pass


@program('expr')
def expr(sh, args, io):
    words, spot = args[1:], [0]
    if not words:
        io.err("expr: missing operand\nTry 'expr --help' for more information.\n")
        return 2
    whole = lambda v: bool(re.fullmatch(r'-?\d{1,18}', v))

    def peek():
        return words[spot[0]] if spot[0] < len(words) else None

    def take():
        if peek() is None:
            raise Bad('syntax error: missing argument after ‘%s’' % words[-1])
        spot[0] += 1
        return words[spot[0] - 1]

    def atom(deep=0):
        w = take()
        if deep > 30:
            raise Bad('syntax error')
        if w == '(':
            v = level(0, deep + 1)
            if peek() != ')':
                raise Bad('syntax error: expecting ‘)’ after ‘%s’' % words[min(spot[0], len(words)) - 1])
            spot[0] += 1
            return v
        if w == 'length':
            return str(len(atom(deep + 1)))
        if w == 'index':
            s, chars = atom(deep + 1), atom(deep + 1)
            return str(min((s.find(c) + 1 for c in chars if c in s), default=0))
        if w == 'substr':
            s, a, n = atom(deep + 1), atom(deep + 1), atom(deep + 1)
            return s[int(a) - 1:int(a) - 1 + int(n)] if whole(a) and whole(n) and int(a) > 0 and int(n) > 0 else ''
        if w == 'match':
            return like(atom(deep + 1), atom(deep + 1))
        return w

    def like(s, p):
        m = matcher('^(?:%s)' % translate(p.lstrip('^'), False)).search(s)
        return (m[1] or '' if m else '') if '\\(' in p else str(len(m[0]) if m else 0)
    ranks = [('|',), ('&',), ('<', '<=', '=', '==', '!=', '>=', '>'), ('+', '-'), ('*', '/', '%'), (':',)]

    def level(k, deep=0):
        if k == len(ranks):
            return atom(deep)
        a = level(k + 1, deep)
        while peek() in ranks[k]:
            op = take()
            b = level(k + 1, deep)
            if op == '|':
                a = a if a not in ('', '0') else b if b else '0'
            elif op == '&':
                a = a if a not in ('', '0') and b not in ('', '0') else '0'
            elif op == ':':
                a = like(a, b)
            elif k == 2:
                x, y = (int(a), int(b)) if whole(a) and whole(b) else (a, b)
                a = str(int({'<': x < y, '<=': x <= y, '=': x == y, '==': x == y, '!=': x != y, '>=': x >= y, '>': x > y}[op]))
            else:
                if not whole(a) or not whole(b):
                    raise Bad('non-integer argument')
                x, y = int(a), int(b)
                if op in '/%' and not y:
                    raise Bad('division by zero')
                q = abs(x) // abs(y) * (1 if (x < 0) == (y < 0) else -1) if y else 0
                a = str(x + y if op == '+' else x - y if op == '-' else x * y if op == '*' else q if op == '/' else x - y * q)
        return a
    try:
        v = level(0)
        if peek() is not None:
            raise Bad('syntax error: unexpected argument ‘%s’' % peek()[:60])
    except Bad as e:
        io.err('expr: %s\n' % e)
        return 2
    io.out(v + '\n')
    return 1 if v in ('', '0') else 0


# --- bytes ----------------------------------------------------------------------------
NAMES = {0: '\\0', 7: '\\a', 8: '\\b', 9: '\\t', 10: '\\n', 11: '\\v', 12: '\\f', 13: '\\r'}


@program('xxd', 'hexdump', 'od', 'hd')
def xxd(sh, args, io):
    what = args[0]
    flags, names = options(args, {'xxd': 'lscg', 'od': 'ANtjw', 'hexdump': 'nse', 'hd': 'ns'}[what])
    if what == 'xxd' and 'r' in flags:
        for _, text in inputs(sh, names, io, what):
            lines = text.splitlines()
            digits = ''.join(lines if 'p' in flags else [re.sub(r'^[0-9a-f]+: ', '', l)[:40] for l in lines])
            digits = re.sub(r'[^0-9A-Fa-f]', '', digits)
            io.out(bytes.fromhex(digits[:len(digits) // 2 * 2]).decode('utf-8', 'surrogateescape'))
        return
    sh.status = 0
    raw = b''.join(t.encode('utf-8', 'surrogateescape') for _, t in inputs(sh, names, io, what))
    skip = number(flags.get('j' if what == 'od' else 's', 0))
    most = number(flags.get({'xxd': 'l', 'od': 'N'}.get(what, 'n'), 65536), 65536)
    raw, out, last = raw[skip:skip + most], [], None
    printable = lambda row: ''.join(chr(c) if 32 <= c < 127 else '.' for c in row)
    if what == 'xxd' and 'p' in flags:
        out = [raw[i:i + 30].hex() for i in range(0, len(raw), 30)]
    kind = str(flags.get('t', 'x1' if 'x1' in flags else 'c' if 'c' in flags else 'x2' if 'x' in flags else 'a' if 'a' in flags else 'o1' if 'b' in flags else 'o2'))
    for i in range(0, len(raw), 16) if not out else ():
        row = raw[i:i + 16]
        if what != 'xxd' and row == last and 'v' not in flags and i + 16 < len(raw):
            out += ['*'] if out[-1] != '*' else []
            continue
        last = row
        if what == 'xxd':
            out.append('%08x: %-39s  %s' % (i + skip, ' '.join(row[j:j + 2].hex() for j in range(0, len(row), 2)), printable(row)))
        elif what == 'hd' or 'C' in flags:
            out.append('%08x  %-23s  %-23s  |%s|' % (i + skip, row[:8].hex(' '), row[8:].hex(' '), printable(row)))
        elif what == 'hexdump':
            out.append('%07x ' % (i + skip) + ' '.join('%04x' % int.from_bytes(row[j:j + 2], 'little') for j in range(0, len(row), 2)).ljust(39))
        else:
            left = '' if flags.get('A') == 'n' else ('%07x' if flags.get('A') == 'x' else '%07d' if flags.get('A') == 'd' else '%07o') % (i + skip)
            if kind[:1] in 'ca':
                out.append(left + ''.join('%4s' % (NAMES.get(c) or (chr(c) if 32 <= c < 127 else '%03o' % c)) for c in row))
            else:
                size = min(8, number(kind[1:2], 4) or 4)
                form = {'x': '%%0%dx' % (size * 2), 'o': '%%0%do' % {1: 3, 2: 6, 4: 11}.get(size, 22), 'd': '%%%dd' % {1: 4, 2: 6, 4: 11}.get(size, 20), 'u': '%%%dd' % {1: 3, 2: 5, 4: 10}.get(size, 20)}.get(kind[0], '%x')
                out.append(left + ''.join(' ' + form % int.from_bytes(row[j:j + size], 'little', signed=kind[0] == 'd') for j in range(0, len(row), size)) + ('  >%s<' % printable(row) if kind.endswith('z') else ''))
    if what != 'xxd' and flags.get('A') != 'n' and (raw or what == 'od'):
        out.append({'od': '%07x' if flags.get('A') == 'x' else '%07d' if flags.get('A') == 'd' else '%07o', 'hexdump': '%08x' if 'C' in flags else '%07x'}.get(what, '%08x') % (len(raw) + skip))
    io.out(''.join(l + '\n' for l in out))
    return sh.status


@program('xargs')
def xargs(sh, args, io):
    i, n, mark, sep, none, loud, by_line = 1, None, None, None, False, False, None
    while i < len(args) and args[i][:1] == '-' and len(args[i]) > 1:
        flag, v = args[i][:2], args[i][2:]
        if flag in ('-n', '-I', '-P', '-L', '-d', '-a', '-s', '-E') and not v:
            i += 1
            if i >= len(args):
                io.err("xargs: option requires an argument -- '%s'\nTry 'xargs --help' for more information.\n" % flag[1])
                return 1
            v = args[i]
        i += 1
        if flag == '-n':
            n = max(1, number(v, 1))
        elif flag in ('-I', '-i'):
            mark = v or '{}'
        elif flag == '-L':
            by_line = max(1, number(v, 1))
        elif flag == '-d':
            sep = unescape(v)[:1]
        elif flag == '-0':
            sep = '\0'
        elif flag == '-r' or args[i - 1] == '--no-run-if-empty':
            none = True
        elif flag == '-t':
            loud = True
        elif flag == '-a':
            io.stdin.text, io.stdin.pos = sh.read(v), 0
    command, text = args[i:] or ['echo'], io.stdin.all()
    if mark:
        items = [l.strip() for l in (text.split(sep) if sep else text.splitlines()) if l.strip()]
        calls = [[a.replace(mark, x) for a in command] for x in items]
    else:
        lines = [text] if by_line is None else text.splitlines()
        words = [text.split(sep)[:-1] if text.endswith(sep) else text.split(sep)] if sep else [[re.sub(r'''\\(.)|"([^"]*)"|'([^']*)\'''', lambda m: m[1] or m[2] or m[3] or '', w) for w in re.findall(r'''(?:\\.|"[^"\n]*"|'[^'\n]*'|[^\s"'\\])+''', l)] for l in lines]
        if by_line:
            words = [sum(words[k:k + by_line], []) for k in range(0, len(words), by_line)]
        words = [w[k:k + n] for w in words for k in range(0, len(w), n)] if n else words
        calls = [command + w for w in words if w] or ([] if none else [command])
    code = 0
    for call in calls[:400]:
        if loud:
            io.err(' '.join(call) + '\n')
        from .shell import IO, In
        got = sh.call(call[:3000], IO(In(''), io.o, io.e))
        got = sh.status if got is None else got
        if got in (126, 127):
            return got
        code = 123 if got else code
    sh.status = code
    return code
