"""Every kind of search pattern: grep's, sed's, and the * and ? of the shell.

They are turned into Python's own patterns. A visitor can type a pattern that
would keep a computer busy for years, so matcher() refuses those.
"""
import functools
import re

BOMB = re.compile(r'[+*|}?][^()]*\)+\s*[+*{]')
CALM = re.compile(r'\((?:\?:)?\[([^\]\\]*)\](?:[+*?]|\{\d{0,2},?\d{0,2}\})?(\\.|[^\\()\[\]+*?{}|.])\)(?:[+*]|\{\d{1,2}(?:,\d{0,2})?\})')
CLASSES = {'space': r'\s', 'digit': '0-9', 'alpha': 'A-Za-z', 'alnum': 'A-Za-z0-9', 'upper': 'A-Z', 'lower': 'a-z', 'blank': r' \t', 'xdigit': '0-9A-Fa-f', 'punct': r'!-/:-@\[-`{-~', 'print': ' -~', 'graph': '!-~', 'cntrl': r'\x00-\x1f'}


def calm(m):
    """([0-9]{1,3}\\.){3} is harmless: the sign at the end is not one of the set."""
    try:
        return m[0] if re.fullmatch('[' + m[1] + ']', m[2][-1]) or m[1][:1] == '^' or m[2][-1].isalnum() else 'x'
    except re.error:
        return m[0]


def brackets(pattern):
    """[[:space:]], []abc] and [^][] mean something else in Python."""
    out, i = '', 0
    while i < len(pattern):
        c = pattern[i]
        if c == '\\':
            out, i = out + pattern[i:i + 2], i + 2
            continue
        end = c == '[' and re.compile(r'\[(\^?)(\]?(?:\[:\w+:\]|[^\]])*)\]').match(pattern, i)
        if end:
            inner = re.sub(r'\[:(\w+):\]', lambda m: CLASSES.get(m[1], ''), end[2].replace('\\', '\\\\') if '[:' not in end[2] else end[2])
            inner = re.sub(r'(?<!\\)[\[\]]', lambda m: '\\' + m[0], inner)
            out, i = out + '[' + end[1] + inner + ']', end.end()
        else:
            out, i = out + c, i + 1
    return out


@functools.lru_cache(200)
def matcher(pattern, flags=0):
    """A search pattern typed by a visitor. (a+)+ can take years: refuse it."""
    if BOMB.search(CALM.sub(calm, pattern[:300])):
        pattern = re.escape(pattern[:300])
    pattern = brackets(pattern[:300])
    try:
        return re.compile(pattern[:300], flags)
    except (re.error, OverflowError, RecursionError):
        return re.compile(re.escape(pattern[:300]), flags)


def translate(pattern, extended):
    """grep and sed write patterns in an older way than Python: \\( \\) and \\| are
    special there, ( ) and | are not. "extended" (-E) is nearly the same as ours."""
    out, i, start = '', 0, True
    while i < len(pattern):
        c, two = pattern[i], pattern[i:i + 2]
        if c == '[':
            m = re.compile(r'\[\^?\]?(?:\[:\w+:\]|[^\]])*\]').match(pattern, i)
            if m:
                out, i, start = out + m[0], m.end(), False
                continue
            out += '\\['
        elif len(two) == 2 and c == '\\':
            d = two[1]
            i += 2
            if d in '<>':
                out += r'\b'
            elif d in 'nt':
                out += '\n' if d == 'n' else '\t'
            elif d in '(){}|+?':
                out += two if extended else d
            else:
                out += two if d in '.*[]^$\\/wWsSbB123456789' else re.escape(d)
            start = not extended and d in '(|'
            continue
        elif not extended and c in '(){}|+?' or c == '*' and start:
            out += '\\' + c
        elif not extended and (c == '^' and not start or c == '$' and i + 1 < len(pattern) and pattern[i + 1:i + 3] not in ('\\)', '\\|')):
            out += '\\' + c
        else:
            out += c
        start = c == '^' or extended and c in '(|'
        i += 1
    return out


@functools.lru_cache(300)
def shape(pattern):
    """*.txt, [a-c]?, a* : a pattern of the shell. "\\*" is a real star.

    The pieces between two stars are tried only once, "(?>...)", so a line
    full of stars is not slower than others.
    """
    pieces, i, pattern = [''], 0, pattern[:400]
    while i < len(pattern):
        c = pattern[i]
        m = re.compile(r'\[[!^]?\]?(?:\[:\w+:\]|[^\]])*\]').match(pattern, i) if c == '[' else None
        if m:
            pieces[-1] += brackets('[^' + m[0][2:] if m[0][1] in '!^' else m[0])
            i = m.end()
            continue
        i += 1
        if c == '*':
            pieces.append('') if pieces[-1] or len(pieces) == 1 else None
        elif c == '?':
            pieces[-1] += '.'
        elif c == '\\' and i < len(pattern):
            pieces[-1] += re.escape(pattern[i])
            i += 1
        else:
            pieces[-1] += re.escape(c)
    if len(pieces) == 1:
        text = pieces[0]
    else:
        text = pieces[0] + ''.join('(?>.*?%s)' % p for p in pieces[1:-1]) + '.*' + pieces[-1]
    try:
        return re.compile(text, re.S)
    except re.error:
        return re.compile(re.escape(pattern))


def escape(text):
    """The opposite: this text has no special signs."""
    return re.sub(r'([*?\[\\])', r'\\\1', text)
