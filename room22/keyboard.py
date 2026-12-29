"""The line editor: what happens on the screen while somebody types.

Arrow keys, Tab, Ctrl+R and the history work like in bash. A program does
not need this, but a person notices at once when the up arrow does nothing.

This file also looks at the rhythm of the keys, to guess who is typing.
"""
import re

CSI = re.compile(r'\x1b\[[0-9;?]*[ -/]*[@-~]|\x1bO.|\x1b[^\[O]', re.S)
COLOR = re.compile(r'\x1b\[[0-9;]*m')
NAMES = {'\x1b[A': 'up', '\x1b[B': 'down', '\x1b[C': 'right', '\x1b[D': 'left', '\x1b[H': 'home', '\x1b[F': 'end', '\x1b[1~': 'home', '\x1b[4~': 'end', '\x1b[7~': 'home', '\x1b[8~': 'end', '\x1b[3~': 'delete',
         '\x1b[5~': 'pageup', '\x1b[6~': 'pagedown', '\x1bOA': 'up', '\x1bOB': 'down', '\x1bOC': 'right', '\x1bOD': 'left', '\x1bOH': 'home', '\x1bOF': 'end', '\x1b[1;5C': 'word-right', '\x1b[1;5D': 'word-left', '\x1bf': 'word-right',
         '\x1bb': 'word-left', '\x1b[200~': 'paste-on', '\x1b[201~': 'paste-off', '\x1b[2~': '', '\x7f': 'back', '\x08': 'back', '\r': 'enter', '\n': 'enter', '\t': 'tab', '\x1b': 'escape'}
LONGEST = 4096


def next_key(text, i=0):
    """(key, where the next one starts). The key is None when an escape code is not complete yet."""
    if text[i] != '\x1b':
        return NAMES.get(text[i], text[i]), i + 1
    m = CSI.match(text, i)
    if m:
        return NAMES.get(m[0], ''), m.end()
    if len(text) > i + 20:
        return '', i + 1
    return None, i


def width_of(text):
    return len(COLOR.sub('', text))


def common(names):
    a, b = min(names), max(names)
    n = 0
    while n < len(a) and n < len(b) and a[n] == b[n]:
        n += 1
    return a[:n]


def columns(names, width):
    """Names in columns, sorted downwards like "ls" does."""
    if not names:
        return ''
    plain = [width_of(n) for n in names]
    for rows in range(1, len(names) + 1):
        cols = [range(i, min(i + rows, len(names))) for i in range(0, len(names), rows)]
        wide = [max(plain[j] for j in c) + 2 for c in cols]
        if sum(wide) - 2 < width or rows == len(names):
            break
    out = []
    for r in range(rows):
        line = [(names[c[r]], plain[c[r]], wide[i]) for i, c in enumerate(cols) if r < len(c)]
        out.append(''.join(n + ' ' * (w - p) for n, p, w in line[:-1]) + line[-1][0])
    return '\n'.join(out) + '\n'


class Editor:
    """One line on the screen. feed() gets a key and returns (text for the
    screen, result). The result is None, ('line', text), ('break', '') or ('eof', '')."""

    def __init__(self, width=80):
        self.width, self.cut, self.used = max(10, width), '', set()

    def start(self, prompt, history=(), complete=None, hidden=False):
        self.lead, _, self.prompt = prompt.rpartition('\n')
        self.before, self.at = list(history), len(history)
        self.complete, self.hidden = complete, hidden
        self.text, self.pos, self.row, self.tabs = '', 0, 0, 0
        self.saved, self.search, self.many, self.paste = '', None, None, False
        return (self.lead + '\n' if self.lead else '') + self.prompt

    # --- drawing -------------------------------------------------------------
    def draw(self, prompt=None):
        """Write the whole line again and put the cursor in its place."""
        shown = self.prompt if prompt is None else prompt
        out = ('\x1b[%dA' % self.row if self.row else '') + '\r\x1b[J' + shown + ('' if self.hidden else self.text)
        start = width_of(shown)
        end, here = start + (0 if self.hidden else len(self.text)), start + (0 if self.hidden else self.pos)
        if end and end % self.width == 0:
            out += ' \r'
        up = end // self.width - here // self.width
        self.row = here // self.width
        out += '\x1b[%dA' % up if up else ''
        if here != end:
            out += '\r' + ('\x1b[%dC' % (here % self.width) if here % self.width else '')
        return out

    def put(self, text):
        if len(self.text) + len(text) > LONGEST:
            return '\a'
        at_end = self.pos == len(self.text)
        self.text = self.text[:self.pos] + text + self.text[self.pos:]
        self.pos += len(text)
        if self.hidden:
            return ''
        if at_end and '\t' not in text:        # the terminal goes to the next line by itself
            here = width_of(self.prompt) + self.pos
            self.row = here // self.width
            return text + (' \r' if here % self.width == 0 else '')
        return self.draw()

    def finish(self):
        """Go below the line before the answer is shown."""
        end = width_of(self.prompt) + (0 if self.hidden else len(self.text))
        down = end // self.width - self.row
        return ('\x1b[%dB' % down if down else '') + '\r\n'

    def plain(self):
        """True when simple letters can be added many at a time."""
        return self.many is None and self.search is None

    # --- keys ----------------------------------------------------------------
    def feed(self, key):
        if self.many is not None:
            return self.answer(key)
        if self.search is not None:
            return self.searching(key)
        if key != 'tab':
            self.tabs = 0
        if key in ('up', 'down', 'left', 'right', 'back', 'tab', 'delete', '\x12'):
            self.used.add(key)
        if key == 'enter':
            return self.done()
        if key == '\x03':
            out = self.finish()
            return '^C' + out, ('break', '')
        if key == '\x04' and not self.text:
            return '', ('eof', '')
        if key == 'tab':
            return (self.put('\t') if self.hidden else self.tab()), None
        if key in ('paste-on', 'paste-off'):
            self.paste = key == 'paste-on'
            return '', None
        move = getattr(self, 'key_' + ACTIONS.get(key, 'none'), None)
        if move:
            return move(), None
        if len(key) == 1 and key >= ' ':
            return self.put(key), None
        return '', None

    def done(self):
        return self.finish(), ('line', self.text)

    def key_left(self):
        self.pos = max(0, self.pos - 1)
        return self.draw()

    def key_right(self):
        self.pos = min(len(self.text), self.pos + 1)
        return self.draw()

    def key_home(self):
        self.pos = 0
        return self.draw()

    def key_end(self):
        self.pos = len(self.text)
        return self.draw()

    def key_back(self):
        if not self.pos:
            return '' if self.hidden else '\a'
        at_end = self.pos == len(self.text)
        self.text = self.text[:self.pos - 1] + self.text[self.pos:]
        self.pos -= 1
        if self.hidden:
            return ''
        here = width_of(self.prompt) + self.pos
        return '\b \b' if at_end and here % self.width and (here + 1) % self.width else self.draw()

    def key_delete(self):
        self.text = self.text[:self.pos] + self.text[self.pos + 1:]
        return self.draw()

    def key_cut_end(self):
        self.cut, self.text = self.text[self.pos:], self.text[:self.pos]
        return self.draw()

    def key_cut_start(self):
        self.cut, self.text, self.pos = self.text[:self.pos], self.text[self.pos:], 0
        return self.draw()

    def key_cut_word(self):
        m = re.search(r'\S*\s*$', self.text[:self.pos])
        self.cut = m[0]
        self.text, self.pos = self.text[:m.start()] + self.text[self.pos:], m.start()
        return self.draw()

    def key_paste(self):
        return self.put(self.cut) if self.cut else ''

    def key_word_left(self):
        self.pos = re.search(r'\w*\W*$', self.text[:self.pos]).start()
        return self.draw()

    def key_word_right(self):
        self.pos += re.match(r'\W*\w*', self.text[self.pos:]).end()
        return self.draw()

    def key_clear(self):
        self.row = 0
        return '\x1b[H\x1b[2J' + self.draw()

    def key_swap(self):
        if self.pos and len(self.text) > 1:
            i = min(self.pos, len(self.text) - 1)
            self.text = self.text[:i - 1] + self.text[i] + self.text[i - 1] + self.text[i + 1:]
            self.pos = i + 1
        return self.draw()

    def older(self, step):
        n = self.at + step
        if self.hidden or not 0 <= n <= len(self.before):
            return '\a'
        if self.at == len(self.before):
            self.saved = self.text
        self.at = n
        self.text = self.saved if n == len(self.before) else self.before[n]
        self.pos = len(self.text)
        return self.draw()

    def key_up(self):
        return self.older(-1)

    def key_down(self):
        return self.older(1)

    # --- Ctrl+R ----------------------------------------------------------------
    def key_search(self):
        self.search, self.found = '', len(self.before)
        return self.draw("(reverse-i-search)`': ")

    def searching(self, key):
        if key in ('\x03', '\x07'):
            self.search, self.text, self.pos = None, '', 0
            return ('^C' + self.finish(), ('break', '')) if key == '\x03' else (self.draw(), None)
        if key == 'enter':
            self.search = None
            out = self.draw()
            return out + self.finish(), ('line', self.text)
        if key == '\x12' or len(key) == 1 and key >= ' ' or key == 'back':
            self.search = self.search[:-1] if key == 'back' else self.search + (key if key != '\x12' else '')
            start = self.found - 1 if key == '\x12' else len(self.before) - 1
            for i in range(start, -1, -1):
                if self.search and self.search in self.before[i]:
                    self.found, self.text = i, self.before[i]
                    self.pos = self.text.index(self.search)
                    break
            return self.draw("(reverse-i-search)`%s': " % self.search), None
        self.search = None
        return self.draw(), None

    # --- Tab -------------------------------------------------------------------
    def tab(self):
        if not self.complete:
            return '\a'
        start, names = self.complete(self.text[:self.pos])
        if not names:
            return '\a'
        word = self.text[start:self.pos]
        best = common(names)
        if len(names) == 1:
            best += '' if best.endswith('/') else ' '
        if len(best) > len(word) and best.startswith(word):
            self.tabs = 0
            self.text = self.text[:start] + best + self.text[self.pos:]
            self.pos = start + len(best)
            return self.draw()
        self.tabs += 1
        if self.tabs < 2:
            return '\a'
        if len(names) > 100:
            self.many = names
            return self.finish() + 'Display all %d possibilities? (y or n)' % len(names)
        return self.finish() + self.listed(names)

    def listed(self, names):
        self.row = 0
        return columns([n.rstrip('/').rsplit('/', 1)[-1] + '/' * n.endswith('/') for n in names], self.width).replace('\n', '\r\n') + self.draw()

    def answer(self, key):
        names, self.many = self.many, None
        if key in ('y', ' '):
            return '\r\n' + self.listed(names), None
        self.row = 0
        return '\r\n' + self.draw(), None


ACTIONS = {'left': 'left', 'right': 'right', 'home': 'home', 'end': 'end', 'up': 'up', 'down': 'down', 'back': 'back', 'delete': 'delete', 'word-left': 'word_left', 'word-right': 'word_right',
           '\x01': 'home', '\x05': 'end', '\x02': 'left', '\x06': 'right', '\x10': 'up', '\x0e': 'down', '\x04': 'delete', '\x0b': 'cut_end', '\x15': 'cut_start', '\x17': 'cut_word', '\x19': 'paste', '\x0c': 'clear', '\x12': 'search', '\x14': 'swap'}


def complete(sh, text):
    """What Tab can add: (where the word starts, [full words])."""
    from .own import past
    m = re.search(r'(?:[^\s;&|<>()\\=]|\\.)*$', text)
    start, word = m.start(), m[0]
    before = text[:start].rstrip()
    first = not before or before[-1] in ';&|(' or re.search(r'(^|[;&|]\s*)(sudo|time|nohup|which|man|type|exec)$', before)
    if word[:1] == '$':
        return start, sorted('$' + k for k in sh.vars if k.startswith(word[1:]))
    if first and '/' not in word:
        names = set(sh.builtins) | set(sh.aliases) | set(sh.funcs)
        for folder in dict.fromkeys(sh.vars.get('PATH', '').split(':')[:10]):
            names.update(sh.layer.list(sh.path(folder)) if folder else ())
        return start, sorted(n for n in names if n.startswith(word))[:3000]
    verb = re.split(r'[;&|]\s*', before)[-1].split()
    verb = verb[1:] if verb[:1] == ['sudo'] else verb
    if verb and verb[0] in ('ssh', 'ping', 'scp', 'telnet', 'nc', 'host') and '/' not in word and not (verb[0] == 'scp' and ':' in word):
        who, at, host = word.rpartition('@')
        texts = [n.text(sh) for n in (sh.layer.raw(p) for p in ('/etc/hosts', sh.home + '/.ssh/config', sh.home + '/.ssh/known_hosts')) if n is not None] + past(sh)
        hosts = re.findall(r'\b[a-z][a-z-]*-\d\d\b|\bportal\b', '\n'.join(texts)[:50000])
        found = sorted({who + at + h for h in hosts if h.startswith(host)})
        if found:
            return start, found
    if verb and verb[0] in ('systemctl', 'service', 'journalctl') and len(verb) > 1:
        return start, sorted(u for u in sh.world.services if u.startswith(word))
    folder, slash, part = word.rpartition('/')
    try:
        path = sh.path((folder + slash).replace('\\', '') or '.')
    except Exception:
        return start, []
    node = sh.layer.raw(path)
    if node is None or node.kind != 'd' or not sh.allowed(node, 4):
        return start, []
    out = []
    for n in sh.layer.list(path)[:3000]:
        if n.startswith(part.replace('\\', '')) and (n[0] != '.' or part[:1] == '.'):
            kind = sh.layer.get(n, path)
            kind = kind.kind if kind is not None else 'f'
            if verb[:1] == ['cd'] and kind != 'd':
                continue
            out.append(folder + slash + re.sub(r'([ ()&;\'"$])', r'\\\1', n) + ('/' if kind == 'd' else ''))
    return start, out


class Rhythm:
    """Person or program? People type key by key, slowly and unevenly."""

    def __init__(self):
        self.last, self.gaps, self.single, self.bulk, self.whole = None, [], 0, 0, False

    def note(self, text, now):
        enter = text in ('\r', '\n', '\r\n')
        if enter and self.whole and now - self.last < .3:    # a whole line, and its Enter in the next packet: Telnet programs do that
            self.bulk += 1
        elif len(text) <= 2 or text[0] == '\x1b' and len(text) < 7:
            self.single += 1
            if self.last is not None and now - self.last < 5 and len(self.gaps) < 400:
                self.gaps.append(now - self.last)
        elif len(text) >= 4 and re.search(r'[\r\n]', text):
            self.bulk += 1
        self.whole = len(text) >= 4 and not re.search(r'[\r\n\x1b]', text)
        self.last = now

    def verdict(self, used=()):
        """(True, False or None, the reason)"""
        gaps = self.gaps
        if len(gaps) >= 6:
            mean = sum(gaps) / len(gaps)
            spread = (sum((g - mean) ** 2 for g in gaps) / len(gaps)) ** .5
            if mean < .012 or spread < mean * .12:
                return False, 'keys come at the speed of a machine'
            if self.single > self.bulk * 3:
                return True, 'types key by key' + (', uses ' + ', '.join(sorted({NICE[u] for u in used})) if used else '')
        if used and self.single > 2:
            return True, 'uses ' + ', '.join(sorted({NICE[u] for u in used}))
        if self.bulk >= 2 and self.single < 3:
            return False, 'sends whole lines at once'
        return None, ''


NICE = {'up': 'the history', 'down': 'the history', 'left': 'the arrows', 'right': 'the arrows', 'back': 'backspace', 'tab': 'Tab', 'delete': 'delete', '\x12': 'Ctrl+R'}
