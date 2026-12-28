"""Calculations: $((...)) of the shell, and the command "bc".

Both are written by hand, sign by sign, so no text of a visitor is ever given
to Python to calculate.
"""
import decimal
import re

from .commands import inputs, options, program

TOKENS = re.compile(r'\s*(0[xX][0-9a-fA-F]{1,16}|\d{1,2}#[0-9a-zA-Z]{1,40}|\d{1,19}(?![\w.])|[A-Za-z_]\w*(?:\[[^\]]{0,80}\])?|<<=|>>=|\*\*|\+\+|--|<<|>>|<=|>=|==|!=|&&|\|\||[-+*/%&|^]=|[-+*/%()<>!&|^~?:=,])')
LEVELS = [('||',), ('&&',), ('|',), ('^',), ('&',), ('==', '!='), ('<', '>', '<=', '>='), ('<<', '>>'), ('+', '-'), ('*', '/', '%'), ('**',)]
TO = ('=', '+=', '-=', '*=', '/=', '%=', '<<=', '>>=', '&=', '|=', '^=')


class Wrong(Exception):
    pass


def wrap(n):
    return (n + 2 ** 63) % 2 ** 64 - 2 ** 63


class Sum:
    """One calculation with 64-bit numbers. "names" has get(name) and put(name, text)."""

    def __init__(self, text, names, depth=0):
        self.text, self.names, self.depth, self.tokens, self.places, i = text.strip(), names, depth, [], [], 0
        if len(self.text) > 1000 or depth > 8:
            raise Wrong('%s: expression recursion level exceeded' % self.text[:60])
        while i < len(self.text):
            m = TOKENS.match(self.text, i)
            if not m:
                rest = self.text[i:].strip()
                raise Wrong('%s: %s (error token is "%s")' % (self.text[:200], 'value too great for base' if rest[:1].isdigit() else 'syntax error: invalid arithmetic operator', rest[:80]))
            self.tokens.append(m[1])
            self.places.append(m.start(1))
            i = m.end()
        self.at, self.dry = 0, 0         # dry: the side of ?: and && that does not count

    def run(self):
        if not self.tokens:
            return 0
        n = self.comma()
        if self.at < len(self.tokens):
            self.fail('syntax error in expression')
        return n

    def fail(self, why):
        where = self.places[self.at] if self.at < len(self.places) else self.places[-1] if self.places else 0
        raise Wrong('%s: %s (error token is "%s")' % (self.text[:200], why, self.text[where:][:80]))

    def next(self):
        return self.tokens[self.at] if self.at < len(self.tokens) else ''

    def eat(self, sign):
        if self.next() != sign:
            self.fail('missing `%s\'' % sign if sign == ')' else 'syntax error in expression')
        self.at += 1

    def comma(self):
        n = self.assign()
        while self.next() == ',':
            self.at += 1
            n = self.assign()
        return n

    def assign(self):
        t = self.next()
        op = self.tokens[self.at + 1] if self.at + 1 < len(self.tokens) else ''
        if op in TO and re.match(r'[A-Za-z_]', t):
            self.at += 2
            new = self.assign()
            if op != '=':
                new = self.work(op[:-1], self.name(t), new)
            return self.put(t, new)
        n = self.level(0)
        if self.next() == '?':
            self.at += 1
            self.dry += not n
            a = self.assign()
            self.dry -= not n
            self.eat(':')
            self.dry += bool(n)
            b = self.assign()
            self.dry -= bool(n)
            return a if n else b
        return n

    def put(self, name, n):
        if not self.dry:
            self.names.put(name, str(wrap(n)))
        return wrap(n)

    def name(self, t):
        raw = str(self.names.get(t) or '0').strip()
        if re.fullmatch(r'-?[1-9]\d{0,17}|0', raw):
            return int(raw)
        return Sum(raw, self.names, self.depth + 1).run()

    def number(self, t):
        try:
            if t[:2] in ('0x', '0X'):
                return wrap(int(t, 16))
            if '#' in t:
                base, _, digits = t.partition('#')
                return wrap(int(digits, int(base)))
            return wrap(int(t, 8) if t[0] == '0' and len(t) > 1 else int(t))
        except ValueError:
            self.at -= 1
            self.fail('value too great for base')

    def value(self, deep=0):
        t = self.next()
        if not t or deep > 60:
            self.at = max(0, self.at - 1)
            self.fail('syntax error: operand expected')
        self.at += 1
        if t == '(':
            n = self.comma()
            self.eat(')')
            return n
        if t in ('-', '+', '!', '~'):
            n = self.value(deep + 1)
            return wrap({'-': -n, '+': n, '!': int(not n), '~': ~n}[t])
        if t in ('++', '--'):
            name = self.next()
            if not re.match(r'[A-Za-z_]', name):
                self.fail('syntax error: operand expected')
            self.at += 1
            return self.put(name, self.name(name) + (1 if t == '++' else -1))
        if t[0].isdigit():
            return self.number(t)
        if not re.match(r'[A-Za-z_]', t):
            self.at -= 1
            self.fail('syntax error: operand expected')
        n = self.name(t)
        if self.next() in ('++', '--'):
            self.put(t, n + (1 if self.next() == '++' else -1))
            self.at += 1
        return n

    def level(self, k):
        if k == len(LEVELS):
            return self.value()
        a = self.level(k + 1)
        while self.next() in LEVELS[k]:
            op = self.next()
            self.at += 1
            skip = op == '&&' and not a or op == '||' and bool(a)
            self.dry += skip
            here = self.at
            b = self.level(k + 1)
            self.dry -= skip
            if op in '/%' and b == 0:
                if self.dry:
                    b = 1
                else:
                    self.at = here
                    self.fail('division by 0')
            a = self.work(op, a, b)
        return a

    def work(self, op, a, b):
        if op in '/%':
            if not b:
                self.fail('division by 0')
            q = abs(a) // abs(b) * (1 if (a < 0) == (b < 0) else -1)
            return wrap(q if op == '/' else a - q * b)
        if op == '**':
            if b < 0:
                self.fail('exponent less than 0')
            return wrap(pow(a, min(b, 64) if abs(a) > 1 else b % 2 + 2, 2 ** 64)) if b else 1
        return wrap({'||': lambda: int(bool(a or b)), '&&': lambda: int(bool(a and b)), '|': lambda: a | b, '^': lambda: a ^ b,
                     '&': lambda: a & b, '==': lambda: int(a == b), '!=': lambda: int(a != b), '<': lambda: int(a < b),
                     '>': lambda: int(a > b), '<=': lambda: int(a <= b), '>=': lambda: int(a >= b), '<<': lambda: a << (b & 63),
                     '>>': lambda: a >> (b & 63), '+': lambda: a + b, '-': lambda: a - b, '*': lambda: a * b}[op]())


class Table(dict):
    def put(self, name, text):
        self[name] = text


def math(text, names=None):
    """The answer, or 0 when it is not a calculation. For python3 -c and friends."""
    try:
        return Sum(text, Table(names or {})).run()
    except (Wrong, RecursionError):
        return 0


# --- bc ----------------------------------------------------------------------
WORDS = re.compile(r'\s*(\d{1,60}(?:\.\d{0,60})?|\.\d{1,60}|[a-z]\w*|"[^"]*"|[-+*/%^]=|\+\+|--|<=|>=|==|!=|&&|\|\||[-+*/%^()<>=!;{}])')


class Desk:
    """The calculator "bc": as many digits as you ask with "scale=5"."""

    def __init__(self, out):
        self.out, self.names, self.steps = out, {'scale': decimal.Decimal(0), 'ibase': decimal.Decimal(10), 'obase': decimal.Decimal(10), 'last': decimal.Decimal(0)}, 0
        self.box = decimal.Context(prec=220, Emax=9999, Emin=-9999, rounding=decimal.ROUND_DOWN)

    def cut(self, n, places):
        return n.quantize(decimal.Decimal(1).scaleb(-min(places, 100)), context=self.box) if places >= 0 else n

    def show(self, n):
        base = int(self.names['obase'])
        if base in range(2, 17) and base != 10 and n == n.to_integral_value():
            v, digits = abs(int(n)), ''
            while v or not digits:
                digits, v = '0123456789ABCDEF'[v % base] + digits, v // base
            return ('-' if n < 0 else '') + digits
        text = format(n, 'f')
        return '0' if not n else re.sub(r'^(-?)0\.', r'\1.', text)

    def line(self, text):
        self.words, i = [], 0
        while i < len(text.rstrip()):
            m = WORDS.match(text, i)
            if not m:
                raise Wrong('illegal character: %s' % text[i:].strip()[:1])
            self.words.append(m[1])
            i = m.end()
        self.at = 0
        while self.at < len(self.words):
            w = self.words[self.at]
            if w == ';':
                self.at += 1
                continue
            if w in ('quit', 'halt'):
                return False
            if w[0] == '"':
                self.out(w[1:-1])
                self.at += 1
                continue
            quiet = self.words[self.at + 1:self.at + 2] and self.words[self.at + 1][-1] == '=' and self.words[self.at + 1] not in ('==', '!=', '<=', '>=')
            n = self.level(0)
            if self.at < len(self.words) and self.words[self.at] != ';':
                raise Wrong('syntax error')
            if not quiet:
                self.names['last'] = n
                self.out(self.show(n) + '\n')
        return True

    def next(self):
        return self.words[self.at] if self.at < len(self.words) else ''

    def level(self, k, deep=0):
        self.steps += 1
        if self.steps > 5000 or deep > 60:
            raise Wrong('syntax error')
        rows = [('||',), ('&&',), ('==', '!=', '<', '>', '<=', '>='), ('+', '-'), ('*', '/', '%'), ('^',)]
        if k == 0 and re.match('[a-z]', self.next()) and self.words[self.at + 1:self.at + 2] and self.words[self.at + 1] in ('=', '+=', '-=', '*=', '/=', '^=', '%='):
            name, op = self.words[self.at:self.at + 2]
            self.at += 2
            v = self.level(0, deep + 1)
            v = v if op == '=' else self.work(op[0], self.names.get(name, decimal.Decimal(0)), v)
            self.names[name] = v
            return v
        if k == len(rows):
            return self.value(deep)
        a = self.level(k + 1, deep)
        while self.next() in rows[k] and self.next():
            op = self.next()
            self.at += 1
            b = self.level(k + 1 if op != '^' else k, deep + 1)
            a = self.work(op, a, b)
        return a

    def work(self, op, a, b):
        scale, own = int(self.names['scale']), lambda n: max(0, -n.as_tuple().exponent)
        try:
            if op in '+-':
                return self.box.add(a, b) if op == '+' else self.box.subtract(a, b)
            if op == '*':
                return self.cut(self.box.multiply(a, b), min(own(a) + own(b), max(scale, own(a), own(b))))
            if op in '/%':
                if not b:
                    raise Wrong('Runtime error (func=(main), adr=3): Divide by zero')
                q = self.cut(self.box.divide(a, b), scale)
                return q if op == '/' else self.box.subtract(a, self.box.multiply(q, b))
            if op == '^':
                n = int(b)
                if abs(n) > 400:
                    raise Wrong('Runtime error (func=(main), adr=3): exponent too large in raise')
                p = self.box.power(a, abs(n))
                return self.cut(p, min(own(a) * n, max(scale, own(a)))) if n >= 0 else self.cut(self.box.divide(decimal.Decimal(1), p), scale)
        except decimal.DecimalException:
            raise Wrong('Runtime error (func=(main), adr=3): number too large') from None
        return decimal.Decimal(int({'==': a == b, '!=': a != b, '<': a < b, '>': a > b, '<=': a <= b, '>=': a >= b, '&&': bool(a and b), '||': bool(a or b)}[op]))

    def value(self, deep):
        w = self.next()
        self.at += 1
        if w == '(':
            n = self.level(0, deep + 1)
            if self.next() != ')':
                raise Wrong('syntax error')
            self.at += 1
            return n
        if w == '-':
            return -self.level(5, deep + 1)
        if w == '!':
            return decimal.Decimal(int(not self.value(deep + 1)))
        if w[:1].isdigit() or w[:1] == '.':
            base = int(self.names['ibase'])
            return decimal.Decimal(int(w, base)) if base in range(2, 10) and w.isdigit() and all(int(c) < base for c in w) else decimal.Decimal(w)
        if w in ('sqrt', 'length', 's', 'c', 'a', 'l', 'e') and self.next() == '(':
            n = self.value(deep + 1)
            scale = int(self.names['scale'])
            if w == 'sqrt':
                if n < 0:
                    raise Wrong('Runtime error (func=(main), adr=3): Square root of a negative number')
                return self.cut(self.box.sqrt(n), max(scale, -n.as_tuple().exponent))
            if w == 'length':
                return decimal.Decimal(len(n.as_tuple().digits))
            if w in 'le' and (w == 'e' or n > 0) and abs(n) < 5000:
                return self.cut(self.box.ln(n) if w == 'l' else self.box.exp(n), scale)
            import math as m
            return self.cut(decimal.Decimal(repr({'s': m.sin, 'c': m.cos, 'a': m.atan, 'l': lambda _: 0.0, 'e': lambda _: 0.0}[w](float(n)))), scale)
        if re.match('[a-z]', w):
            return self.names.get(w, decimal.Decimal(0))
        raise Wrong('syntax error')


@program('bc', on='ubuntu20 ubuntu22 ubuntu24 redhat')
def bc(sh, args, io):
    flags, names = options(args)
    desk = Desk(io.out)
    if 'l' in flags or 'mathlib' in flags:
        desk.names['scale'] = decimal.Decimal(20)
    if sh.live(io) and io.stdin.keys and not names:
        from .apps import talk
        sh.app = talk(sh, desk)
        return 0
    n = 0
    for _, text in inputs(sh, names, io, 'bc'):
        for line in text.splitlines()[:2000]:
            n += 1
            try:
                if not desk.line(re.sub(r'#.*|/\*.*?\*/', '', line)):
                    return 0
            except Wrong as e:
                io.err('(standard_in) %d: %s\n' % (n, e) if 'Runtime' not in str(e) else '%s\n' % e)
            except (decimal.DecimalException, OverflowError, ValueError):
                io.err('(standard_in) %d: syntax error\n' % n)
