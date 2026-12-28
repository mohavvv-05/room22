"""A small awk. Attackers use it in almost every script, to pick a column or
to find the programs that use much of the processor.

The program is read into a tree of small Python functions. It can count, compare,
print, use fields, variables, lists, if, while and for. Nothing else exists in
here, so nothing else can happen.
"""
import re
import time

from .commands import inputs, matcher, program
from .node import DiskError
from .parse import Parser, unescape

TOKEN = re.compile(r'''[ \t\r]*(?:\\\n)?(?:(\#[^\n]*)|(\d+\.?\d*(?:[eE][-+]?\d+)?|\.\d+)|("(?:[^"\\\n]|\\.)*")|([A-Za-z_]\w*)|(\+\+|--|&&|\|\||[-+*/%^]=|==|!=|<=|>=|>>|!~|\*\*|[-+*/%^!<>~=?:;,(){}\[\]$|\n])|(.))''', re.S)
REGEX = re.compile(r'[ \t]*/((?:[^/\\\n\[]|\\.|\[\^?\]?[^\]\n]*\])*)/')
NUMBER = re.compile(r'\s*[-+]?(\d+\.?\d*([eE][-+]?\d+)?|\.\d+([eE][-+]?\d+)?)')
KNOWN = {'length', 'substr', 'index', 'split', 'sub', 'gsub', 'match', 'sprintf', 'tolower', 'toupper', 'int', 'sqrt', 'rand', 'srand', 'systime', 'system', 'close', 'fflush'}
WORDS = {'if', 'else', 'while', 'for', 'in', 'do', 'break', 'continue', 'next', 'exit', 'delete', 'print', 'printf', 'BEGIN', 'END', 'getline', 'function'}
LONG = 200_000


class Wrong(Exception):
    pass


class Next(Exception):
    pass


class Exit(Exception):
    pass


class Break(Exception):
    pass


class Continue(Exception):
    pass


class Field(str):
    """Text from outside. When it looks like a number, it is compared as one."""


def num(v):
    if isinstance(v, (int, float)):
        return v
    m = NUMBER.match(v)
    if not m:
        return 0
    n = float(m[0][:60])
    return 0 if n in (float('inf'), float('-inf')) else int(n) if n == int(n) and abs(n) < 1e15 else n


def text(v):
    if isinstance(v, str):
        return v
    return '%d' % v if v == int(v) and abs(v) < 1e16 else '%.6g' % v


def true(v):
    if isinstance(v, Field) and looks(v):
        return num(v) != 0
    return v != '' if isinstance(v, str) else v != 0


def looks(v):
    return not isinstance(v, str) or isinstance(v, Field) and (v == '' and v is EMPTY or bool(re.fullmatch(NUMBER.pattern + r'\s*', v)))


EMPTY = Field('')


def compare(op, a, b):
    if looks(a) and looks(b):
        a, b = num(a), num(b)
    else:
        a, b = text(a), text(b)
    return int({'<': a < b, '<=': a <= b, '==': a == b, '!=': a != b, '>': a > b, '>=': a >= b}[op])


def form(args):
    """printf"""
    if not args:
        return ''
    left = list(args[1:])

    def one(m):
        if m[3] == '%':
            return '%'
        flags, wide, kind = m[1], m[2], m[3]
        if '*' in wide:
            wide = str(int(num(left.pop(0)))) if left else ''
        big = re.fullmatch(r'(-?\d{0,3})(\.\d{0,3})?', wide)
        wide = wide if big else ''
        v = left.pop(0) if left else ''
        try:
            if kind == 'c':
                return ('%' + flags.replace('0', '') + wide + 's') % (chr(int(v) % 0xd800) if not isinstance(v, str) else v[:1])
            if kind == 's':
                return ('%' + flags.replace('0', '') + wide + 's') % text(v)
            return ('%' + flags + wide + ('d' if kind in 'iu' else kind)) % (int(num(v)) if kind in 'diuoxX' else float(num(v)))
        except (ValueError, OverflowError):
            return ''
    return re.sub(r'%([-+ 0#]{0,5})([\d.*]*)([diouxXeEfFgGcs%])', one, text(args[0]))[:LONG]


class Program:
    def __init__(self, code, sh, io):
        self.code, self.sh, self.io, self.pos, self.deep = code, sh, io, 0, 0
        self.vars = {'FS': ' ', 'OFS': ' ', 'ORS': '\n', 'NR': 0, 'FNR': 0, 'RS': '\n', 'FILENAME': '', 'SUBSEP': '\x1c', 'RSTART': 0, 'RLENGTH': -1, 'ENVIRON': dict(sh.vars), 'ARGC': 1}
        self.line, self.fields, self.files = '', [], {}
        self.kind = self.word = None
        self.value_before = False
        self.step()
        self.first, self.rules, self.last = [], [], []
        self.read_rules()

    # --- reading the program ---------------------------------------------
    def step(self):
        self.value_before = self.kind in ('number', 'string', 'name') and self.word not in WORDS or self.word in (')', ']', '$') and self.kind == 'op'
        while True:
            m = TOKEN.match(self.code, self.pos)
            if not m or m.end() == self.pos:
                self.kind = self.word = None
                return
            self.start, self.pos = self.pos, m.end()
            if m[1] is None:
                break
        self.kind = 'number' if m[2] else 'string' if m[3] else 'name' if m[4] else 'op' if m[5] else 'bad'
        self.word = m[2] or m[3] or m[4] or m[5] or m[6]

    def bad(self):
        near = 'end of file' if self.word is None else 'newline' if self.word == '\n' else self.word
        raise Wrong('line %d: syntax error at or near %s' % (self.code.count('\n', 0, self.pos) + 1, near))

    def take(self, *words):
        if self.kind in ('op', 'name') and self.word in words:
            word = self.word
            self.step()
            return word
        return None

    def need(self, word):
        if not self.take(word):
            self.bad()

    def lines(self):
        while self.take('\n', ';'):
            pass

    def read_rules(self):
        self.lines()
        while self.kind:
            if self.word in ('BEGIN', 'END') and self.kind == 'name':
                where = self.first if self.take('BEGIN') else self.take('END') and self.last
                where.append(self.block())
            else:
                until = test = None
                if self.word != '{':
                    test = self.expr()
                    if self.take(','):
                        until = self.expr()
                body = self.block() if self.word == '{' else None
                self.rules.append([test, until, body, False])
            self.lines()

    def block(self):
        self.need('{')
        todo = []
        self.lines()
        while self.word != '}':
            todo.append(self.statement())
            self.lines()
        self.step()

        def run():
            for x in todo:
                x()
        return run

    def deeper(self):
        self.deep += 1
        if self.deep > 60:
            self.bad()

    def statement(self):
        self.deeper()
        try:
            return self.block() if self.word == '{' and self.kind == 'op' else self.simple()
        finally:
            self.deep -= 1

    def body(self):
        while self.take('\n'):
            pass
        return (lambda: None) if self.take(';') else self.statement()

    def simple(self):
        if self.kind == 'name' and self.word in WORDS:
            word = self.take(*WORDS)
            if word == 'if':
                self.need('(')
                test = self.expr()
                self.need(')')
                yes, no = self.body(), None
                spot = self.pos, self.kind, self.word, self.value_before
                self.lines()
                if self.take('else'):
                    no = self.body()
                else:
                    self.pos, self.kind, self.word, self.value_before = spot
                return lambda: yes() if true(test()) else no() if no else None
            if word == 'while':
                self.need('(')
                test = self.expr()
                self.need(')')
                return self.loop(test, self.body())
            if word == 'do':
                body = self.body()
                self.lines()
                self.need('while')
                self.need('(')
                test = self.expr()
                self.need(')')
                again = self.loop(test, body)

                def once():
                    try:
                        body()
                    except Continue:
                        pass
                    except Break:
                        return
                    again()
                return once
            if word == 'for':
                return self.read_for()
            if word in ('print', 'printf'):
                return self.read_print(word)
            if word == 'delete':
                name = self.name()
                key = self.key() if self.word == '[' else None
                return lambda: self.table(name).clear() if key is None else self.table(name).pop(key(), None)
            if word == 'exit':
                code = self.expr() if self.kind and self.word not in (';', '}', '\n') else None

                def leave():
                    raise Exit(int(num(code())) & 255 if code else 0)
                return leave
            if word in ('next', 'break', 'continue'):
                what = {'next': Next, 'break': Break, 'continue': Continue}[word]

                def jump():
                    raise what
                return jump
            self.bad()
        return self.expr()

    def loop(self, test, body, after=None):
        def run():
            while test is None or true(test()):
                self.sh.step()
                try:
                    body()
                except Continue:
                    pass
                except Break:
                    break
                if after:
                    after()
        return run

    def read_for(self):
        self.need('(')
        m = re.match(r'\s*(\w+)\s+in\s+(\w+)\s*\)', self.code[self.start:])
        if m and self.kind == 'name':
            one, many = m[1], m[2]
            self.pos = self.start + m.end()
            self.step()
            body = self.body()

            def each():
                for k in list(self.table(many)):
                    self.sh.step()
                    self.vars[one] = Field(k)
                    try:
                        body()
                    except Continue:
                        pass
                    except Break:
                        break
            return each
        start = self.statement() if self.word != ';' else None
        self.need(';')
        test = self.expr() if self.word != ';' else None
        self.need(';')
        after = self.statement() if self.word != ')' else None
        self.need(')')
        run = self.loop(test, self.body(), after)
        return lambda: (start() if start else None, run())

    def read_print(self, word):
        self.quiet, args = True, []                              # ">" means a file here, not a comparison
        closed = self.word == '(' and self.whole()
        if closed:
            self.step()
            self.quiet = False
        while self.kind and self.word not in (';', '}', '\n', '>', '>>', '|', ')'):
            args.append(self.expr())
            if not self.take(','):
                break
        if closed:
            self.need(')')
        self.quiet, where, name = True, self.take('>', '>>', '|'), None
        if where:
            name = self.joined()
        self.quiet = False

        def run():
            v = [x() for x in args]
            out = form(v) if word == 'printf' else (text(self.vars['OFS']).join(map(text, v)) if v else self.line) + text(self.vars['ORS'])
            if not where:
                self.io.out(out)
                return
            to = text(name())
            if where == '|':
                self.files.setdefault('|' + to, []).append(out)
            elif to in ('/dev/stdout', '-'):
                self.io.out(out)
            elif to == '/dev/stderr':
                self.io.err(out)
            else:
                self.sh.store(self.sh.path(to), out, where == '>>' or to in self.files)
                self.files[to] = []
        return run
    quiet = False

    def whole(self):
        """Do these brackets hold everything that print should print?"""
        depth, i, quoted = 0, self.start, False
        while i < len(self.code):
            c = self.code[i]
            if quoted:
                i += c == '\\'
                quoted = c != '"' if c != '\\' else True
            elif c == '"':
                quoted = True
            elif c in '()':
                depth += 1 if c == '(' else -1
                if not depth:
                    return bool(re.match(r'\s*($|[;}>|\n])', self.code[i + 1:]))
            i += 1
        return False

    # --- expressions, the weakest first ------------------------------------
    def expr(self):
        self.deeper()
        try:
            left = self.either()
            if self.take('?'):
                yes = self.expr()
                self.need(':')
                no = self.expr()
                return lambda: yes() if true(left()) else no()
            op = self.take('=', '+=', '-=', '*=', '/=', '%=', '^=')
            if op:
                if not hasattr(left, 'put'):
                    self.bad()
                right = self.expr()
                return lambda: left.put(right() if op == '=' else self.sum(op[0], left(), right()))
            return left
        finally:
            self.deep -= 1

    def either(self):
        left = self.both()
        while self.take('||'):
            self.lines()
            left = (lambda a, b: lambda: int(true(a()) or true(b())))(left, self.both())
        return left

    def both(self):
        left = self.inside()
        while self.take('&&'):
            self.lines()
            left = (lambda a, b: lambda: int(true(a()) and true(b())))(left, self.inside())
        return left

    def inside(self):
        left = self.like()
        while self.word == 'in' and self.kind == 'name':
            self.step()
            left = (lambda a, name: lambda: int(text(a()) in self.table(name)))(left, self.name())
        return left

    def like(self):
        left = self.order()
        while op := self.take('~', '!~'):
            left = (lambda a, b, no: lambda: int(bool(self.pattern(b).search(text(a()))) != no))(left, self.order(), op == '!~')
        return left

    def order(self):
        left = self.joined()
        op = self.take('<', '<=', '==', '!=', '>=', *(() if self.quiet else ('>',)))
        if op:
            right = self.joined()
            return lambda: compare(op, left(), right())
        return left

    def joined(self):
        left = self.plus()
        while self.kind in ('number', 'string') or self.kind == 'name' and self.word not in WORDS or self.kind == 'op' and self.word in ('$', '!', '(', '++', '--'):
            left = (lambda a, b: lambda: (text(a()) + text(b()))[:LONG])(left, self.plus())
        return left

    def plus(self):
        left = self.times()
        while op := self.take('+', '-'):
            left = (lambda op, a, b: lambda: self.sum(op, a(), b()))(op, left, self.times())
        return left

    def times(self):
        left = self.sign()
        while op := self.take('*', '/', '%'):
            left = (lambda op, a, b: lambda: self.sum(op, a(), b()))(op, left, self.sign())
        return left

    def sign(self):
        self.deeper()
        try:
            op = self.take('!', '-', '+')
            if op:
                x = self.sign()
                return (lambda: int(not true(x()))) if op == '!' else (lambda: -num(x())) if op == '-' else lambda: num(x())
            left = self.atom()
            if self.take('^', '**'):
                right = self.sign()
                return lambda: self.sum('^', left(), right())
            return left
        finally:
            self.deep -= 1

    def sum(self, op, a, b):
        a, b = num(a), num(b)
        if op in '/%' and not b:
            raise Wrong('division by zero' + (' in %' if op == '%' else ''))
        try:
            r = a + b if op == '+' else a - b if op == '-' else a * b if op == '*' else a / b if op == '/' else a - b * int(a / b) if op == '%' else float(a) ** float(b)
            r = float(r) if abs(r) > 1e15 else r
            return int(r) if not isinstance(r, complex) and abs(r) < 1e15 and r == int(r) else 0 if isinstance(r, complex) else r
        except (OverflowError, ValueError, ZeroDivisionError):
            return 0

    def name(self):
        if self.kind != 'name' or self.word in WORDS:
            self.bad()
        word = self.word
        self.step()
        return word

    def key(self):
        self.need('[')
        parts = [self.expr()]
        while self.take(','):
            parts.append(self.expr())
        self.need(']')
        return lambda: '\x1c'.join(text(p()) for p in parts)

    def atom(self):
        if self.kind == 'op' and self.word in ('/', '/='):          # a pattern between slashes
            m = REGEX.match(self.code, self.start)
            if not m:
                self.bad()
            self.pos = m.end()
            self.step()
            rx = m[1].replace('\\/', '/')
            here = lambda: int(bool(matcher(rx).search(self.line)))
            here.rx = rx
            return here
        kind, word = self.kind, self.word
        if kind == 'number':
            self.step()
            v = num(word)
            return lambda: v
        if kind == 'string':
            self.step()
            v = unescape(word[1:-1].replace('\\"', '"').replace('\\/', '/'))
            return lambda: v
        if self.take('('):
            before, self.quiet = self.quiet, False
            x, more = self.expr(), []
            while self.take(','):
                more.append(self.expr())
            self.need(')')
            self.quiet = before
            if more:
                return lambda: '\x1c'.join(text(p()) for p in [x, *more])
            return lambda: x()
        if self.take('$'):
            n = self.atom() if self.word not in ('++', '--', '-') else self.sign()
            return self.change(self.spot(lambda: self.field(int(num(n()))), lambda v: self.set_field(int(num(n())), v)))
        if kind == 'op' and word in ('++', '--'):
            self.step()
            x = self.atom()
            if not hasattr(x, 'put'):
                self.bad()
            return lambda: x.put(self.sum(word[0], x(), 1))
        if kind == 'name' and word in KNOWN:
            self.step()
            return self.call(word)
        if kind == 'name' and word not in WORDS:
            self.step()
            if self.word == '[':
                key = self.key()

                def put(v):
                    t = self.table(word)
                    if len(t) > 20000:
                        raise Wrong('out of memory')
                    t[key()] = v
                    return v

                def get():
                    t, k = self.table(word), key()
                    return t.setdefault(k, EMPTY) if len(t) < 20000 else t.get(k, EMPTY)
                return self.change(self.spot(get, put))
            if word == 'NF':
                return self.change(self.spot(lambda: len(self.fields), self.set_count))
            return self.change(self.spot(lambda: self.plain(word), lambda v: self.vars.__setitem__(word, v) or v))
        self.bad()

    def plain(self, name):
        v = self.vars.get(name, EMPTY)
        if isinstance(v, dict):
            raise Wrong("can't use array %s in a scalar context" % name)
        return v

    @staticmethod
    def spot(get, put):
        def x():
            return get()
        x.put = put
        return x

    def change(self, x):
        """x++ and x--"""
        op = self.take('++', '--') if self.kind == 'op' else None
        if not op:
            return x

        def after():
            old = num(x())
            x.put(self.sum(op[0], old, 1))
            return old
        return after

    # --- running -----------------------------------------------------------
    def table(self, name):
        t = self.vars.setdefault(name, {})
        if not isinstance(t, dict):
            raise Wrong("can't use scalar %s as an array" % name)
        return t

    def pattern(self, x):
        return matcher(x.rx if hasattr(x, 'rx') else text(x()))

    def cut(self, line, fs):
        if fs == ' ':
            return line.split()
        if not line:
            return []
        if fs == '':
            return list(line[:2000])
        return line.split(fs) if len(fs) == 1 and fs != '|' or fs == '|' else self.split_by(fs, line)

    @staticmethod
    def split_by(fs, line):
        out, last = [], 0
        for m in matcher(fs).finditer(line):
            if m.end() > m.start():
                out.append(line[last:m.start()])
                last = m.end()
        return out + [line[last:]]

    def set_line(self, line):
        self.line, self.fields = line, self.cut(line, text(self.vars['FS']))

    def field(self, n):
        if n < 0:
            raise Wrong('attempt to access field %d' % n)
        return Field(self.line) if n == 0 else Field(self.fields[n - 1]) if n <= len(self.fields) else EMPTY

    def set_field(self, n, v):
        if n == 0:
            self.set_line(text(v))
        elif 0 < n < 5000:
            self.fields += [''] * (n - len(self.fields))
            self.fields[n - 1] = text(v)
            self.line = text(self.vars['OFS']).join(self.fields)
        return v

    def set_count(self, v):
        n = min(5000, max(0, int(num(v))))
        self.fields = (self.fields + [''] * n)[:n]
        self.line = text(self.vars['OFS']).join(self.fields)
        return n

    def call(self, name):
        args = []
        if self.take('('):
            before, self.quiet = self.quiet, False
            while self.word != ')':
                self.lines()
                word, spot = self.word, (self.pos, self.kind, self.word, self.start, self.value_before)
                if name == 'split' and len(args) == 1 or name == 'length' and self.kind == 'name' and word not in KNOWN:
                    self.step()                                  # the name of a list
                    if self.word in (',', ')'):
                        args.append(word)
                        if not self.take(','):
                            break
                        continue
                    self.pos, self.kind, self.word, self.start, self.value_before = spot
                args.append(self.expr())
                if not self.take(','):
                    break
            self.need(')')
            self.quiet = before
        elif name != 'length':
            self.bad()
        few = {'substr': 2, 'index': 2, 'split': 2, 'sub': 2, 'gsub': 2, 'match': 2, 'sprintf': 1, 'tolower': 1, 'toupper': 1, 'int': 1, 'sqrt': 1, 'system': 1}.get(name, 0)
        if len(args) < few or name == 'split' and not isinstance(args[1], str):
            self.bad()
        get = lambda i: args[i]()
        if name == 'length':
            if args and isinstance(args[0], str):
                return lambda: len(v if isinstance(v := self.vars.get(args[0], ''), dict) else text(v))
            return lambda: len(text(get(0)) if args else self.line)
        if name == 'substr':
            def part():
                s, a = text(get(0)), round(num(get(1)))
                b = a + round(num(get(2))) if len(args) > 2 else len(s) + 1
                return s[max(0, a - 1):max(0, b - 1)]
            return part
        if name in ('sub', 'gsub'):
            target = args[2] if len(args) > 2 else self.spot(lambda: self.line, lambda v: self.set_field(0, v))

            def swap():
                new = text(get(1))
                fresh = lambda m: re.sub(r'\\\\&|\\&|&', lambda k: '&' if k[0] == '\\&' else m[0] if k[0] == '&' else '\\' + m[0], new)
                done, n = self.pattern(args[0]).subn(fresh, text(target())[:LONG], count=0 if name == 'gsub' else 1)
                if n and hasattr(target, 'put'):
                    target.put(done[:LONG])
                return n
            return swap
        if name == 'split':
            def split():
                s = text(get(0))
                parts = self.split_by(args[2].rx, s) if len(args) > 2 and hasattr(args[2], 'rx') else self.cut(s, text(get(2)) if len(args) > 2 else text(self.vars['FS']))
                self.vars[args[1]] = {str(i): Field(p) for i, p in enumerate(parts[:20000], 1)}
                return len(parts)
            return split
        if name == 'match':
            def match():
                m = self.pattern(args[1]).search(text(get(0)))
                self.vars['RSTART'], self.vars['RLENGTH'] = (m.start() + 1, m.end() - m.start()) if m else (0, -1)
                return self.vars['RSTART']
            return match
        if name == 'system':
            def system():
                self.sh.inside(Parser(text(get(0))[:4000]).program(), self.io)
                return self.sh.status
            return system
        return {
            'index': lambda: text(get(0)).find(text(get(1))) + 1, 'sprintf': lambda: form([a() for a in args]), 'tolower': lambda: text(get(0)).lower(), 'toupper': lambda: text(get(0)).upper(),
            'int': lambda: int(num(get(0))), 'sqrt': lambda: max(0, num(get(0))) ** .5, 'rand': lambda: self.sh.world.rng.random(), 'srand': lambda: 0, 'systime': lambda: int(time.time()),
        }.get(name, lambda: 0)

    def run(self, texts):
        code = 0
        try:
            for x in self.first:
                x()
            if self.rules or self.last:
                for name, all_ in texts():
                    self.vars['FILENAME'], self.vars['FNR'] = name, 0
                    self.records(all_)
        except Exit as e:
            code = e.args[0]
        try:
            for x in self.last:
                x()
        except Exit as e:
            code = e.args[0]
        for to, parts in self.files.items():
            if to[:1] == '|':
                from .shell import IO, In
                self.sh.inside(Parser(to[1:4001]).program(), IO(In(''.join(parts)), self.io.o, self.io.e))
        return code

    def records(self, all_):
        rs = text(self.vars['RS'])
        lines = all_.split(rs) if len(rs) == 1 else re.split(r'\n\n+', all_.strip('\n')) if not rs else self.split_by(rs, all_)
        if lines and not lines[-1].strip('\n'):
            lines.pop()
        for line in lines:
            self.vars['NR'] += 1
            self.vars['FNR'] += 1
            self.set_line(line)
            try:
                for rule in self.rules:
                    test, until, body, on = rule
                    if until:
                        if not on and not true(test()):
                            continue
                        rule[3] = not true(until())
                    elif test and not true(test()):
                        continue
                    if body:
                        body()
                    else:
                        self.io.out(self.line + text(self.vars['ORS']))
            except Next:
                pass


@program('awk', 'gawk', 'mawk')
def awk(sh, args, io):
    given, i = [], 1
    fs = code = None
    while i < len(args) and args[i][:1] == '-' and args[i] not in ('-', '--'):
        flag, v = args[i][:2], args[i][2:]
        if flag in ('-F', '-v', '-f'):
            if not v:
                i += 1
                v = args[i] if i < len(args) else ''
            if flag == '-F':
                fs = '\t' if v == 't' else unescape(v)
            elif flag == '-v':
                given.append(v.partition('='))
            else:
                try:
                    code = (code or '') + sh.read(v)
                except DiskError:
                    io.err('%s: cannot open %s (No such file or directory)\n' % (args[0], v))
                    return 2
        i += 1
    rest = args[i + (args[i:i + 1] == ['--']):]
    if code is None:
        if not rest:
            io.err('Usage: mawk [Options] [Program] [file ...]\n')
            return 2
        code = rest.pop(0)
    try:
        run = Program(code[:20000], sh, io)
        if fs is not None:
            run.vars['FS'] = fs
        for name, _, v in given:
            run.vars[name] = Field(unescape(v))
        files = []
        for a in rest:
            if re.match(r'[A-Za-z_]\w*=', a):
                run.vars[a.partition('=')[0]] = Field(a.partition('=')[2])
            else:
                files.append(a)
        sh.status = 0
        for f in files:
            if f != '-' and sh.layer.get(f, sh.cwd) is None:
                old = sh.world.system.family == 'redhat'
                io.err("awk: fatal: cannot open file `%s' for reading (No such file or directory)\n" % f if old else 'awk: cannot open %s (No such file or directory)\n' % f)
                return 2
        return run.run(lambda: inputs(sh, files, io, args[0])) or sh.status
    except Wrong as e:
        io.err('awk: %s\n' % e)
        return 2
    except (Break, Continue, Next):
        io.err('awk: line 1: syntax error at or near newline\n')
        return 2
