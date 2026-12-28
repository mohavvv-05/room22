"""Reads a line of shell and turns it into a small tree.

Nothing is run here. "a && b | c > f" becomes nested tuples that shell.py
walks through. The words below are the only kinds of tuple:

  ('list',  [(node, op), ...])       op is ; && || & or ''
  ('pipe',  [node, ...], negate, timed)
  ('cmd',   [((name, sub, plus), word)], [word], [redirect])
  ('group', node, [redirect])        { ... }
  ('fork', node, [redirect])         ( ... )
  ('if', [(test, body)], other, [redirect])
  ('for', name, [word], body, [redirect])
  ('while', test, body, until, [redirect])
  ('case', word, [([pattern], body)], [redirect])
  ('func', name, node)
  ('count', word, [redirect])        (( i++ ))
  ('loop', (word, word, word), body, [redirect])     for ((a; b; c))
  ('cond', [word], [redirect])       [[ a == b* ]]

A word is a list of parts: ('lit', text, quoted), ('var', name, op, word,
quoted), ('sub', node, quoted), ('math', word, quoted), ('file', node, quoted)
for <( ... ), ('many', [word], quoted) for x=( ... ), ('array', name, [word],
quoted) for "declare x=( ... )" and ('sign', text, quoted) inside [[ ]].
"""
import re

MAX_DEPTH = 12
NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
STOP = set(' \t\n;&|<>()')
DECLARE = {'export', 'declare', 'typeset', 'local', 'readonly'}
ASSIGN = re.compile(r'([A-Za-z_][A-Za-z0-9_]*)(\[[^\]\n]{1,80}\])?(\+?)=')
RESERVED = {'then', 'else', 'elif', 'fi', 'do', 'done', '}', 'esac'}


class ShellSyntax(Exception):
    pass


class Incomplete(Exception):
    """The line is not finished: a real shell would show "> " and wait."""


BLANKS = re.compile(r'(?:[ \t\r]+|\\\n|#[^\n]*)*')


class Parser:
    def __init__(self, text, depth=0):
        if depth > MAX_DEPTH:
            raise ShellSyntax('maximum nesting reached')
        self.s, self.i, self.depth = text, 0, depth
        self.heredocs, self.cases = [], 0

    # --- small helpers ---------------------------------------------------
    def peek(self, n=1):
        return self.s[self.i:self.i + n]

    def blanks(self):
        self.i = BLANKS.match(self.s, self.i).end()

    def newline(self):
        self.i += 1
        for doc in self.heredocs:
            self.read_heredoc(doc)
        self.heredocs = []

    def lines(self):
        while True:
            self.blanks()
            if self.peek() != '\n':
                return
            self.newline()

    def word_ahead(self):
        """The next plain word, without moving. Used to see "then", "do"..."""
        self.blanks()
        m = re.compile(r'[^\s;&|<>()\'"$`\\]+').match(self.s, self.i)
        return m.group() if m else ''

    def need(self, word):
        self.lines()
        if self.i >= len(self.s):
            raise Incomplete
        if self.word_ahead() != word:
            self.fail()
        self.i += len(word)

    def fail(self):
        self.blanks()
        near = self.peek(2) if self.peek(2) in ('&&', '||', ';;') else self.peek() or 'newline'
        raise ShellSyntax("syntax error near unexpected token `%s'" % ('newline' if near == '\n' else near))

    # --- lists and pipes -------------------------------------------------
    def program(self):
        node = self.list()
        self.lines()
        if self.i < len(self.s):
            self.fail()
        if self.heredocs:
            raise Incomplete
        return node

    def list(self):
        items = []
        while True:
            self.lines()
            if self.i >= len(self.s) or self.peek() == ')' or self.word_ahead() in RESERVED or self.cases and self.peek(2) == ';;':
                break
            node = self.pipe()
            self.blanks()
            two, one = self.peek(2), self.peek()
            if two in ('&&', '||'):
                self.i += 2
                self.lines()
                if self.i >= len(self.s):
                    raise Incomplete
                items.append((node, two))
                continue
            if two == ';;':
                if not self.cases:
                    self.fail()
                items.append((node, ';'))
                break
            if one in (';', '&'):
                self.i += 1
                items.append((node, one))
                continue
            items.append((node, ';'))
            if one != '\n':
                break
        return ('list', items)

    def pipe(self):
        negate = timed = False
        while (word := self.word_ahead()) in ('!', 'time'):
            self.i += len(word)
            negate, timed = negate != (word == '!'), timed or word == 'time'
            if timed and self.word_ahead() == '-p':
                self.i, timed = self.i + 2, '-p'
            if timed and (self.i >= len(self.s) or self.peek() in '\n;'):
                return ('pipe', [('cmd', [], [[('lit', ':', True)]], [])], negate, True)
        nodes = [self.command()]
        while True:
            self.blanks()
            if self.peek() == '|' and self.peek(2) != '||':
                self.i += 2 if self.peek(2) == '|&' else 1
                self.lines()
                if self.i >= len(self.s):
                    raise Incomplete
                nodes.append(self.command())
            else:
                return ('pipe', nodes, negate, timed)

    # --- one command -----------------------------------------------------
    def deeper(self, reader):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise ShellSyntax('maximum nesting reached')
        try:
            return reader()
        finally:
            self.depth -= 1

    def command(self):
        self.blanks()
        ahead = self.word_ahead()
        if ahead == '[[' and self.s[self.i + 2:self.i + 3] in (' ', '\t', '\n'):
            return self.condition() + (self.redirects(),)
        if self.peek(2) == '((' and (end := self.sum_end(self.i + 2)):
            inner, self.i = self.s[self.i + 2:end], end + 2
            return ('count', Parser(inner, self.depth + 1).quoted(None), self.redirects())
        if self.peek() == '(' or ahead in ('{', 'if', 'for', 'while', 'until', 'case'):
            return self.deeper(lambda: self.compound(ahead)) + (self.redirects(),)
        m = re.compile(r'(?:function[ \t]+([^\s;&|<>()\'"$`\\=]+)(?:[ \t]*\([ \t]*\))?|([^\s;&|<>()\'"$`\\=]+)[ \t]*\([ \t]*\))').match(self.s, self.i)
        if m:
            self.i = m.end()
            self.lines()
            if self.i >= len(self.s):
                raise Incomplete
            start = self.i
            return ('func', m[1] or m[2], self.deeper(self.command), self.s[start:self.i])
        assigns, words, redirects = [], [], []
        while True:
            self.blanks()
            r = self.redirect()
            if r:
                redirects.append(r)
                continue
            if self.i >= len(self.s) or self.peek() in '\n;&|()' or self.peek() in '<>' and self.peek(2)[1:] != '(':
                break
            m = ASSIGN.match(self.s, self.i)
            if m and not words:
                self.i = m.end()
                sub = Parser(m[2][1:-1], self.depth + 1).quoted(None) if m[2] else None
                if self.peek() == '(':
                    assigns.append(((m[1], sub, m[3]), [('many', self.many(), True)]))
                    continue
                empty = self.i >= len(self.s) or self.peek() in STOP
                assigns.append(((m[1], sub, m[3]), [] if empty else self.word()))
            elif m and self.s[m.end():m.end() + 1] == '(' and len(words[0]) == 1 and words[0][0][0] == 'lit' and words[0][0][1] in DECLARE:
                self.i = m.end()
                words.append([('array', m[1] + m[3], self.many(), True)])
            else:
                words.append(self.word())
        if not (assigns or words or redirects):
            self.fail()
        return ('cmd', assigns, words, redirects)

    def redirects(self):
        out = []
        while (r := self.redirect()):
            out.append(r)
        return out

    def many(self):
        """The words of x=( ... )"""
        self.i += 1
        many = []
        self.lines()
        while self.i < len(self.s) and self.peek() != ')':
            if self.peek() in STOP:
                self.fail()
            many.append(self.word())
            self.lines()
        self.close(')')
        return many

    def sum_end(self, i):
        """Where the "))" of a calculation is, or 0."""
        deep = 0
        while i < len(self.s):
            c = self.s[i]
            if c == '(':
                deep += 1
            elif c == ')':
                if not deep:
                    return i if self.s[i + 1:i + 2] == ')' else 0
                deep -= 1
            i += 1
        return 0

    def regex(self):
        """After =~ the signs ( | ) < > belong to the pattern."""
        parts, deep = [], 0
        while self.i < len(self.s):
            c = self.peek()
            if c in ' \t\n' and deep <= 0:
                break
            if c in STOP:
                deep += (c == '(') - (c == ')')
                parts.append(('lit', c, False))
                self.i += 1
            else:
                parts += self.word()
        return parts

    def condition(self):
        """[[ a && b ]]: inside, && and < are words, not operators."""
        words = []
        self.i += 2
        while True:
            self.lines()
            if self.i >= len(self.s):
                raise Incomplete
            sign = self.peek(2) if self.peek(2) in ('&&', '||') else self.peek() if self.peek() in '()<>' else ''
            if self.peek() in ';&|' and not sign:
                self.fail()
            self.i += len(sign)
            words.append([('sign', sign, True)] if sign else self.regex() if words and words[-1] == [('lit', '=~', False)] else self.word())
            if words[-1] == [('lit', ']]', False)]:
                return ('cond', words[:-1])

    def compound(self, ahead):
        if self.peek() == '(':
            self.i += 1
            cases, self.cases = self.cases, 0
            body = self.list()
            self.close(')')
            self.cases = cases
            return ('fork', body)
        if ahead == 'case':
            self.i += 4
            self.lines()
            if self.i >= len(self.s):
                raise Incomplete
            word, arms = self.word(), []
            self.need('in')
            self.cases += 1
            while True:
                self.lines()
                if self.i >= len(self.s):
                    raise Incomplete
                if self.word_ahead() == 'esac':
                    self.i += 4
                    break
                if self.peek() == '(':
                    self.i += 1
                patterns = []
                while True:
                    self.blanks()
                    if self.i < len(self.s) and self.peek() in STOP:
                        self.fail()
                    patterns.append(self.word())
                    self.blanks()
                    if self.peek() != '|':
                        break
                    self.i += 1
                self.close(')')
                arms.append((patterns, self.list()))
                self.lines()
                if self.peek(2) == ';;':
                    self.i += 2
                elif self.word_ahead() != 'esac':
                    if self.i >= len(self.s):
                        raise Incomplete
                    self.fail()
            self.cases -= 1
            return ('case', word, arms)
        self.i += len(ahead)
        if ahead == '{':
            body = self.list()
            self.need('}')
            return ('group', body)
        if ahead == 'if':
            tests, other = [], None
            test = self.list()
            self.need('then')
            tests.append((test, self.list()))
            while True:
                self.lines()
                word = self.word_ahead()
                if word == 'elif':
                    self.i += 4
                    test = self.list()
                    self.need('then')
                    tests.append((test, self.list()))
                elif word == 'else':
                    self.i += 4
                    other = self.list()
                else:
                    self.need('fi')
                    return ('if', tests, other)
        if ahead == 'for':
            self.blanks()
            if self.peek(2) == '((' and (end := self.sum_end(self.i + 2)):
                three = self.s[self.i + 2:end].split(';')
                if len(three) != 3:
                    self.fail()
                self.i = end + 2
                self.blanks()
                self.i += self.peek() == ';'
                return ('loop', tuple(Parser(t, self.depth + 1).quoted(None) for t in three), self.body())
            m = NAME.match(self.s, self.i)
            if not m:
                self.fail()
            self.i = m.end()
            words = [[('var', '@', '', [], True)]]           # "for x; do" means "$@"
            self.lines()
            if self.word_ahead() == 'in':
                words = []
                self.i += 2
                self.blanks()
                while self.i < len(self.s) and self.peek() not in '\n;':
                    if self.peek() in STOP:          # "for x in (" once looped for ever here
                        self.fail()
                    words.append(self.word())
                    self.blanks()
            if self.peek() == ';':
                self.i += 1
            return ('for', m.group(), words, self.body())
        test = self.list()                       # while, until
        return ('while', test, self.body(), ahead == 'until')

    def body(self):
        self.need('do')
        body = self.list()
        self.need('done')
        return body

    def close(self, char):
        self.lines()
        if self.i >= len(self.s):
            raise Incomplete
        if self.peek() != char:
            self.fail()
        self.i += 1

    def redirect(self):
        self.blanks()
        m = re.compile(r'(\d*)(&>>|&>|>>|>&|>\||<<<|<<-|<<|<&|<>|>(?!\()|<(?!\())').match(self.s, self.i)
        if not m:
            return None
        self.i = m.end()
        self.blanks()
        fd, op = m.group(1), m.group(2)
        if self.i >= len(self.s) or self.peek() in '\n;&|()':
            self.fail()
        word = self.word()
        out = [fd, op, word]
        if op in ('<<', '<<-'):
            self.heredocs.append(out)
        return out

    def read_heredoc(self, doc):
        end = ''.join(p[1] for p in doc[2] if p[0] == 'lit')
        quoted = any(p[0] == 'lit' and p[2] for p in doc[2])
        body = []
        while True:
            if self.i >= len(self.s):
                raise Incomplete
            stop = self.s.find('\n', self.i)
            stop = len(self.s) if stop < 0 else stop
            line = self.s[self.i:stop]
            self.i = min(stop + 1, len(self.s))
            if doc[1] == '<<-':
                line = line.lstrip('\t')
            if line == end:
                break
            body.append(line + '\n')
            if stop >= len(self.s):
                raise Incomplete
        text = ''.join(body)
        doc[1] = '<<<<'
        doc[2] = [('lit', text, True)] if quoted else Parser(text, self.depth + 1).quoted(None)
        self.i -= 1                              # give the newline back to lines()
        if self.peek() != '\n':
            self.i += 1

    # --- words -----------------------------------------------------------
    def word(self):
        parts, plain = [], []

        def flush():
            if plain:
                parts.append(('lit', ''.join(plain), False))
                plain.clear()

        while self.i < len(self.s):
            c = self.s[self.i]
            if self.peek(2) in ('<(', '>('):            # bash <(curl ...)
                flush()
                self.i += 2
                cases, self.cases = self.cases, 0
                node = self.deeper(self.list)
                self.close(')')
                self.cases = cases
                parts.append(('file', node, True))
                continue
            if c in STOP:
                break
            if c == '\\':
                self.i += 1
                if self.i >= len(self.s):
                    raise Incomplete
                if self.s[self.i] != '\n':
                    flush()
                    parts.append(('lit', self.s[self.i], True))
                self.i += 1
            elif c == "'":
                flush()
                parts.append(('lit', self.single(), True))
            elif c == '"':
                flush()
                self.i += 1
                inner = self.quoted('"')
                parts.extend(inner or [('lit', '', True)])
            elif self.peek(2) == "$'":
                flush()
                self.i += 1
                parts.append(('lit', unescape(self.single(True)), True))
            elif c in '$`':
                part = self.dollar(False)
                if part[0] == 'lit':
                    plain.append(part[1])
                else:
                    flush()
                    parts.append(part)
            else:
                plain.append(c)
                self.i += 1
        flush()
        return parts

    def single(self, escapes=False):
        self.i += 1
        start = self.i
        while self.i < len(self.s) and self.s[self.i] != "'":
            self.i += 2 if escapes and self.s[self.i] == '\\' else 1
        if self.i >= len(self.s):
            raise Incomplete
        self.i += 1
        return self.s[start:self.i - 1]

    def quoted(self, end):
        """The inside of "...": only $, ` and \\ keep their meaning."""
        parts, plain = [], []
        while True:
            if self.i >= len(self.s):
                if end is None:
                    break
                raise Incomplete
            c = self.s[self.i]
            if c == end:
                self.i += 1
                break
            if c == '\\' and self.i + 1 < len(self.s):
                nxt = self.s[self.i + 1]
                plain.append(nxt if nxt in '$`"\\' else '' if nxt == '\n' else c + nxt)
                self.i += 2
            elif c in '$`':
                part = self.dollar(True)
                if part[0] == 'lit':
                    plain.append(part[1])
                else:
                    if plain:
                        parts.append(('lit', ''.join(plain), True))
                        plain = []
                    parts.append(part)
            else:
                plain.append(c)
                self.i += 1
        if plain:
            parts.append(('lit', ''.join(plain), True))
        return parts

    def brace(self, quoted, pattern):
        """The inside of ${x:-...}, up to the } that ends it."""
        parts, plain = [], []

        def flush():
            if plain:
                parts.append(('lit', ''.join(plain), False))
                plain.clear()
        while True:
            if self.i >= len(self.s):
                raise Incomplete
            c = self.s[self.i]
            if c == '}':
                self.i += 1
                flush()
                return parts
            if c == '"':
                flush()
                self.i += 1
                parts.extend(self.quoted('"') or [('lit', '', True)])
            elif c == "'" and (pattern or not quoted):
                flush()
                parts.append(('lit', self.single(), True))
            elif c == '\\' and self.i + 1 < len(self.s) and (pattern or not quoted or self.s[self.i + 1] in '$`"\\}'):
                flush()
                parts.append(('lit', self.s[self.i + 1], True))
                self.i += 2
            elif c in '$`':
                flush()
                parts.append(self.dollar(quoted and not pattern))
            else:
                plain.append(c)
                self.i += 1

    def dollar(self, quoted):
        if self.peek() == '`':
            self.i += 1
            inner = []
            while True:
                if self.i >= len(self.s):
                    raise Incomplete
                c = self.s[self.i]
                self.i += 1
                if c == '`':
                    break
                if c == '\\' and self.peek() in ('`', '\\', '$'):
                    c = self.peek()
                    self.i += 1
                inner.append(c)
            return ('sub', Parser(''.join(inner), self.depth + 1).program(), quoted)
        if self.peek(3) == '$((':
            end = self.sum_end(self.i + 3)
            if end:
                inner = self.s[self.i + 3:end]
                self.i = end + 2
                return ('math', Parser(inner, self.depth + 1).quoted(None), quoted)
            if self.s.count(')', self.i) < 2:
                raise Incomplete
        if self.peek(2) == '$(':
            self.i += 2
            cases, self.cases = self.cases, 0
            node = self.deeper(self.list)
            self.close(')')
            self.cases = cases
            return ('sub', node, quoted)
        if self.peek(2) == '${':
            m = re.compile(r'\$\{([#!]?)([A-Za-z_][A-Za-z0-9_]*(?:\[[^\]\n]{1,80}\])?|[0-9]+|[@*#?$!-])').match(self.s, self.i)
            start, self.i = self.i, m.end() if m else self.i
            if m and m[1]:
                if self.peek() == '}':
                    self.i += 1
                    return ('var', m[2], 'len' if m[1] == '#' else 'keys' if m[2].endswith(('[@]', '[*]')) else 'via', [], quoted)
                m = None
            m2 = re.compile(r':?[-=+?]|%%?|##?|:|/[/#%]?|\^\^?|,,?|@(?=[QUuLa]\})').match(self.s, self.i) if m else None
            if not m2 and self.peek() != '}' or not m:
                end = self.s.find('}', start)
                if end < 0:
                    raise Incomplete
                self.i = end + 1
                return ('var', self.s[start:end + 1], 'bad', [], quoted)
            op = m2.group() if m2 else ''
            self.i = m2.end() if m2 else self.i
            word = self.deeper(lambda: self.brace(quoted, op[:1] in ('%', '#', '/')))
            return ('var', m[2], op, word, quoted)
        m = re.compile(r'\$([A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!-])').match(self.s, self.i)
        if m:
            self.i = m.end()
            return ('var', m.group(1), '', [], quoted)
        self.i += 1
        return ('lit', '$', quoted)


ESCAPES = re.compile(r'\\(x[0-9a-fA-F]{1,2}|0?[0-7]{1,3}|[abefnrtv\\\'"c])')
SIMPLE = {'a': '\a', 'b': '\b', 'e': '\x1b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t', 'v': '\v', '\\': '\\', "'": "'", '"': '"'}


def unescape(text, echo=False):
    r"""$'...' and echo -e: turn \x41, \101 and \n into the real characters."""
    def one(m):
        code = m.group(1)
        if code[0] == 'x':
            return byte(int(code[1:], 16))
        if echo and code[0] in '1234567\'"':
            return m[0]                          # "echo" only knows \0101
        if code[0].isdigit():
            return byte(int(code, 8) & 255)
        return SIMPLE.get(code, '')
    text = ESCAPES.sub(one, text)
    return text.encode('utf-8', 'surrogateescape').decode('utf-8', 'surrogateescape')


def byte(n):
    return bytes([n]).decode('utf-8', 'surrogateescape')
