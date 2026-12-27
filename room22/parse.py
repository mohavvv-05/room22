"""Reads a line of shell and turns it into a small tree.

Nothing is run here. "a && b | c > f" becomes nested tuples that shell.py
walks through. The words below are the only kinds of tuple:

  ('list',  [(node, op), ...])       op is ; && || & or ''
  ('pipe',  [node, ...], negate)
  ('cmd',   [(name, word)], [word], [redirect])
  ('group', node, [redirect])        { ... } and ( ... )
  ('if', [(test, body)], other, [redirect])
  ('for', name, [word], body, [redirect])
  ('while', test, body, until, [redirect])
  ('func', name, node)

A word is a list of parts: ('lit', text, quoted), ('var', name, op, word,
quoted), ('sub', node, quoted), ('math', word, quoted).
"""
import re

MAX_DEPTH = 12
NAME = re.compile(r'[A-Za-z_][A-Za-z0-9_]*')
STOP = set(' \t\n;&|<>()')
RESERVED = {'then', 'else', 'elif', 'fi', 'do', 'done', '}', 'esac'}


class ShellSyntax(Exception):
    pass


class Incomplete(Exception):
    """The line is not finished: a real shell would show "> " and wait."""


class Parser:
    def __init__(self, text, depth=0):
        if depth > MAX_DEPTH:
            raise ShellSyntax('maximum nesting reached')
        self.s, self.i, self.depth = text, 0, depth
        self.heredocs = []

    # --- small helpers ---------------------------------------------------
    def peek(self, n=1):
        return self.s[self.i:self.i + n]

    def blanks(self):
        while self.i < len(self.s):
            if self.s[self.i] in ' \t\r':
                self.i += 1
            elif self.peek(2) == '\\\n':
                self.i += 2
            elif self.s[self.i] == '#':
                while self.i < len(self.s) and self.s[self.i] != '\n':
                    self.i += 1
            else:
                break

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
            if self.i >= len(self.s) or self.peek() == ')' or self.word_ahead() in RESERVED:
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
                self.fail()
            if one in (';', '&'):
                self.i += 1
                items.append((node, one))
                continue
            items.append((node, ';'))
            if one != '\n':
                break
        return ('list', items)

    def pipe(self):
        negate = False
        self.blanks()
        if self.word_ahead() == '!':
            self.i += 1
            negate = True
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
                return ('pipe', nodes, negate)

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
        if self.peek() == '(' or ahead in ('{', 'if', 'for', 'while', 'until'):
            node = self.deeper(lambda: self.compound(ahead))
            redirects = []
            while (r := self.redirect()):
                redirects.append(r)
            return node + (redirects,)
        m = re.compile(r'(?:function[ \t]+)?([^\s;&|<>()\'"$`\\=]+)[ \t]*\([ \t]*\)').match(self.s, self.i)
        if m:
            self.i = m.end()
            self.lines()
            if self.i >= len(self.s):
                raise Incomplete
            return ('func', m.group(1), self.deeper(self.command))
        assigns, words, redirects = [], [], []
        while True:
            self.blanks()
            r = self.redirect()
            if r:
                redirects.append(r)
                continue
            if self.i >= len(self.s) or self.peek() in '\n;&|()':
                break
            m = None if words else re.compile(r'([A-Za-z_][A-Za-z0-9_]*)=').match(self.s, self.i)
            if m:
                self.i = m.end()
                empty = self.i >= len(self.s) or self.peek() in STOP
                assigns.append((m.group(1), [] if empty else self.word()))
            else:
                words.append(self.word())
        if not (assigns or words or redirects):
            self.fail()
        return ('cmd', assigns, words, redirects)

    def compound(self, ahead):
        if self.peek() == '(':
            self.i += 1
            body = self.list()
            self.close(')')
            return ('group', body)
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
            m = NAME.match(self.s, self.i)
            if not m:
                self.fail()
            self.i = m.end()
            words = []
            self.lines()
            if self.word_ahead() == 'in':
                self.i += 2
                self.blanks()
                while self.i < len(self.s) and self.peek() not in '\n;':
                    if self.peek() in STOP:          # "for x in (" once looped for ever here
                        self.fail()
                    words.append(self.word())
                    self.blanks()
            if self.peek() == ';':
                self.i += 1
            self.need('do')
            body = self.list()
            self.need('done')
            return ('for', m.group(), words, body)
        test = self.list()                       # while, until
        self.need('do')
        body = self.list()
        self.need('done')
        return ('while', test, body, ahead == 'until')

    def close(self, char):
        self.lines()
        if self.i >= len(self.s):
            raise Incomplete
        if self.peek() != char:
            self.fail()
        self.i += 1

    def redirect(self):
        self.blanks()
        m = re.compile(r'(\d*)(&>>|&>|>>|>&|>\||<<<|<<-|<<|<&|<>|>|<)').match(self.s, self.i)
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
            end = self.s.find('))', self.i)
            if end < 0:
                raise Incomplete
            inner = self.s[self.i + 3:end]
            self.i = end + 2
            return ('math', Parser(inner, self.depth + 1).quoted(None), quoted)
        if self.peek(2) == '$(':
            self.i += 2
            node = self.deeper(self.list)
            self.close(')')
            return ('sub', node, quoted)
        if self.peek(2) == '${':
            m = re.compile(r'\$\{(#?)([A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!])').match(self.s, self.i)
            if not m:
                raise ShellSyntax('bad substitution')
            self.i = m.end()
            if m.group(1):
                self.close('}')
                return ('var', m.group(2), 'len', [], quoted)
            m2 = re.compile(r':?[-=+?]|%%?|##?|:(?=[\d$ ])|//?').match(self.s, self.i)
            op = m2.group() if m2 else ''
            self.i = m2.end() if m2 else self.i
            word = self.deeper(lambda: self.quoted('}'))
            return ('var', m.group(2), op, word, quoted)
        m = re.compile(r'\$([A-Za-z_][A-Za-z0-9_]*|[0-9@*#?$!])').match(self.s, self.i)
        if m:
            self.i = m.end()
            return ('var', m.group(1), '', [], quoted)
        self.i += 1
        return ('lit', '$', quoted)


ESCAPES = re.compile(r'\\(x[0-9a-fA-F]{1,2}|0?[0-7]{1,3}|[abefnrtv\\\'"c])')
SIMPLE = {'a': '\a', 'b': '\b', 'e': '\x1b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t', 'v': '\v', '\\': '\\', "'": "'", '"': '"'}


def unescape(text):
    r"""echo -e: turn \x41, \101 and \n into the real characters."""
    def one(m):
        code = m.group(1)
        if code[0] == 'x':
            return byte(int(code[1:], 16))
        if code[0].isdigit():
            return byte(int(code, 8) & 255)
        return SIMPLE.get(code, '')
    text = ESCAPES.sub(one, text)
    return text.encode('utf-8', 'surrogateescape').decode('utf-8', 'surrogateescape')


def byte(n):
    return bytes([n]).decode('utf-8', 'surrogateescape')
