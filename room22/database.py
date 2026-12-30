"""A very small database that only pretends.

It understands the questions attackers ask: show databases, show tables,
select with where and limit, drop, insert. The rows are invented from the
seed when somebody asks for them. What a visitor changes is kept on their
own layer, so a dropped table stays dropped, for them alone.
"""
import base64
import hashlib
import random
import re
import time

from .commands import matcher, program
from .company import DOMAIN

FIRST = 'Aino Bram Carla Dario Edda Filip Gwen Henk Ilse Jonas Katya Lars Mirela Niko Oona Pavel Quinn Rosa Sven Tilda Ugo Vera Wim Ylva Zeno'.split()
LAST = 'Aaltonen Berg Costa Dahl Ekholm Ferrant Grau Holm Iversen Jansen Keller Lindgren Moreau Nyberg Okker Petrov Rask Solberg Toivonen Ulrich Vance Winther'.split()
PLACES = 'Tromso Gdansk Rotterdam Turku Hamburg Aarhus Riga Bergen Malmo Tallinn'.split()


def person(r):
    return r.choice(FIRST), r.choice(LAST)


def crypt(r):
    return '$2y$10$' + base64.b64encode(r.randbytes(40), b'./').decode()[:53]


def when(r, back=300):
    return time.strftime('%F %T', time.gmtime(1798400000 - r.randint(3600, back * 86400)))


def _drivers(r, i):
    a, b = person(r)
    return [i, '%s %s' % (a, b), 'C%s' % r.randint(1, 9) + str(r.randint(10 ** 7, 10 ** 8)), '+47 555 01%02d' % r.randint(0, 99), 'T-%02d' % r.randint(1, 24), r.choice(['active', 'active', 'active', 'leave'])]


def _shipments(r, i):
    a, b = r.sample(PLACES, 2)
    return [i, 'BF-%d' % (10000 + i), a, b, r.randint(120, 24000), r.choice(['delivered'] * 5 + ['on the road', 'customs']), when(r)]


def _invoices(r, i):
    return [i, 'BF-%d' % (10000 + i * 3), r.choice(['Nordfisk AS', 'Kaelo Timber', 'Harbour Foods', 'Polar Paper', 'Ostsee Kontor', 'Lumen Glass']), '%d.%02d' % (r.randint(180, 42000), r.randint(0, 99)), 'EUR', r.choice(['paid'] * 4 + ['open'])]


def _users(r, i):
    a, b = person(r)
    return [i, '%s %s' % (a, b), '%s.%s@%s' % (a.lower(), b.lower(), 'borealine.example' if i < 9 else 'customer%d.example' % r.randint(1, 60)), crypt(r), 'admin' if i < 3 else 'staff' if i < 9 else 'customer', when(r)]


def _declarations(r, i):
    return [i, 'BF-%d' % (10000 + i * 2), r.choice(['T1', 'EUR1', 'EX-A', 'IM-A']), '%04d.%02d' % (r.randint(1000, 9700), r.randint(10, 90)), r.choice(['accepted'] * 6 + ['pending', 'refused']), when(r)]


def _wp_users(r, i):
    login = ['webmaster', 'editor', 'petra'][i - 1]
    return [i, login, '$P$B' + base64.b64encode(r.randbytes(30), b'./').decode()[:30], login, '%s@borealine.example' % login, '', when(r, 900), '', 0, login.title()]


# database -> table -> (rows, [(column, type, key)], maker of one row)
TABLES = {
    'freight': {
        'drivers': (41, [('id', 'int(11)', 'PRI'), ('name', 'varchar(80)', ''), ('licence', 'varchar(20)', 'UNI'), ('phone', 'varchar(20)', ''), ('truck', 'varchar(8)', ''), ('status', "enum('active','leave')", '')], _drivers),
        'invoices': (18422, [('id', 'int(11)', 'PRI'), ('shipment', 'varchar(16)', 'MUL'), ('customer', 'varchar(80)', ''), ('amount', 'decimal(10,2)', ''), ('currency', 'char(3)', ''), ('status', 'varchar(12)', '')], _invoices),
        'shipments': (55231, [('id', 'int(11)', 'PRI'), ('ref', 'varchar(16)', 'UNI'), ('origin', 'varchar(40)', ''), ('destination', 'varchar(40)', ''), ('weight_kg', 'int(11)', ''), ('status', 'varchar(20)', ''), ('updated_at', 'datetime', '')], _shipments),
        'trucks': (24, [('id', 'int(11)', 'PRI'), ('code', 'varchar(8)', 'UNI'), ('plate', 'varchar(12)', ''), ('last_service', 'datetime', '')], lambda r, i: [i, 'T-%02d' % i, '%s %d' % (''.join(r.choice('ABDEFHKLNRSTVX') for _ in range(2)), r.randint(10000, 99999)), when(r)]),
    },
    'portal': {
        'declarations': (9120, [('id', 'bigint(20) unsigned', 'PRI'), ('shipment', 'varchar(16)', 'MUL'), ('form', 'varchar(8)', ''), ('hs_code', 'varchar(12)', ''), ('status', 'varchar(12)', ''), ('created_at', 'timestamp', '')], _declarations),
        'migrations': (17, [('id', 'int(10) unsigned', 'PRI'), ('migration', 'varchar(255)', ''), ('batch', 'int(11)', '')], lambda r, i: [i, '2024_%02d_%02d_000000_step_%d' % (r.randint(1, 12), r.randint(1, 28), i), 1 + i // 6]),
        'sessions': (212, [('id', 'varchar(255)', 'PRI'), ('user_id', 'bigint(20) unsigned', 'MUL'), ('last_activity', 'int(11)', '')], lambda r, i: [r.randbytes(20).hex(), r.randint(1, 640), 1798400000 - r.randint(0, 90000)]),
        'users': (640, [('id', 'bigint(20) unsigned', 'PRI'), ('name', 'varchar(255)', ''), ('email', 'varchar(255)', 'UNI'), ('password', 'varchar(255)', ''), ('role', 'varchar(20)', ''), ('created_at', 'timestamp', '')], _users),
    },
    'wordpress': {
        'bf_options': (188, [('option_id', 'bigint(20) unsigned', 'PRI'), ('option_name', 'varchar(191)', 'UNI'), ('option_value', 'longtext', ''), ('autoload', 'varchar(20)', '')],
                       lambda r, i: [i, *([('siteurl', 'http://www.' + DOMAIN), ('home', 'http://www.' + DOMAIN), ('blogname', 'Borealine Freight'), ('admin_email', 'webmaster@borealine.example')][i - 1] if i < 5 else ('widget_%d' % i, 'a:0:{}')), 'yes']),
        'bf_posts': (96, [('ID', 'bigint(20) unsigned', 'PRI'), ('post_author', 'bigint(20) unsigned', 'MUL'), ('post_date', 'datetime', ''), ('post_title', 'text', ''), ('post_status', 'varchar(20)', '')],
                     lambda r, i: [i, r.randint(1, 3), when(r, 900), r.choice(['New route to %s', 'Meet us in %s', 'Winter timetable for %s']) % r.choice(PLACES), 'publish']),
        'bf_users': (3, [('ID', 'bigint(20) unsigned', 'PRI'), ('user_login', 'varchar(60)', 'MUL'), ('user_pass', 'varchar(255)', ''), ('user_nicename', 'varchar(50)', ''), ('user_email', 'varchar(100)', ''), ('user_url', 'varchar(100)', ''), ('user_registered', 'datetime', ''),
                         ('user_activation_key', 'varchar(255)', ''), ('user_status', 'int(11)', ''), ('display_name', 'varchar(250)', '')], _wp_users),
    },
}
SYSTEM = {'information_schema': ['COLUMNS', 'PROCESSLIST', 'SCHEMATA', 'TABLES', 'USER_PRIVILEGES'], 'mysql': ['columns_priv', 'db', 'global_priv', 'proc', 'tables_priv', 'user'], 'performance_schema': []}
# account -> (marked password, the databases it may see)
ACCOUNTS = {'root': ('dbroot', None), 'portal': ('portal', ('portal', 'freight')), 'wp': ('wp', ('wordpress',)), 'backup': ('db', None)}
VERSION = '10.5.28-MariaDB-0+deb11u1'


class SqlError(Exception):
    pass


CONSTANT = re.compile(r"-?\d{1,15}|'[^']{0,200}'")


def certain(bit):
    """True or False for a condition without a column, like 1=1 or 1=0. None when a column is in it."""
    m = re.fullmatch(r"\s*(\d{1,15}|'[^']{0,200}')\s*(?:(=|!=|<>)\s*(\d{1,15}|'[^']{0,200}')\s*)?", bit)
    if not m:
        return None
    if not m[2]:
        return m[1].strip("'") not in ('', '0')
    return (m[1].strip("'").lower() == m[3].strip("'").lower()) == (m[2] == '=')


class Database:
    """One connection of one visitor."""

    def __init__(self, sh, account, db=None):
        co = sh.world.co
        self.sh, self.account, self.db = sh, account, db
        self.layer = (sh.guest.layer(co.machine('db')) if sh.guest and sh.world.role != 'db' else sh.layer).sql
        self.where = 'localhost' if sh.world.role == 'db' else sh.world.ip

    def may(self, db):
        only = ACCOUNTS[self.account][1]
        return only is None or db in only or db == 'information_schema'

    def bases(self):
        made = [n[0] for n, v in self.layer.items() if len(n) == 1 and v]
        gone = {n[0] for n, v in self.layer.items() if len(n) == 1 and not v}
        return sorted(n for n in [*TABLES, *SYSTEM, *made] if n not in gone and self.may(n))

    def tables(self, db):
        base = list(TABLES.get(db, SYSTEM.get(db, [])))
        return sorted({t for t in base if self.layer.get((db, t), 1) is not None} | {n[1] for n, v in self.layer.items() if len(n) == 2 and n[0] == db and v})

    def table(self, name):
        db, _, t = name.replace('`', '').rpartition('.')
        db = db or self.db
        if not db:
            raise SqlError('ERROR 1046 (3D000): No database selected')
        if not self.may(db):
            raise SqlError("ERROR 1142 (42000): SELECT command denied to user '%s'@'%s' for table '%s'" % (self.account, self.where, t[:60]))
        if (db, t) == ('mysql', 'user'):
            r = random.Random('mysql' + self.sh.world.co.seed)
            return ['Host', 'User', 'Password', 'plugin'], 5, lambda i: [('localhost', 'root'), ('localhost', 'mariadb.sys'), (self.sh.world.co.net + '%', 'portal'), (self.sh.world.co.net + '%', 'wp'), (self.sh.world.co.net + '%', 'backup')][i - 1] + (
                '*' + hashlib.sha1((r'%d' % i + self.sh.world.co.seed).encode(), usedforsecurity=False).hexdigest().upper(), 'mysql_native_password'), (db, t)
        mine = self.layer.get((db, t), 1)
        if mine is None or mine == 1 and t not in TABLES.get(db, {}):
            raise SqlError("ERROR 1146 (42S02): Table '%s.%s' doesn't exist" % (db[:60], t[:60]))
        if mine != 1:
            return mine['columns'], len(mine['rows']), lambda i: mine['rows'][i - 1], (db, t)
        count, columns, make = TABLES[db][t]
        seed = self.sh.world.co.seed
        return [c[0] for c in columns], count, lambda i: make(random.Random('%s:%s:%s:%d' % (seed, db, t, i)), i), (db, t)

    def run(self, text):
        """One question. Returns (columns, rows, message)."""
        q = re.sub(r'\s+', ' ', re.sub(r'/\*.*?\*/|--\s.*|#.*', ' ', text[:4000])).strip().rstrip(';').strip()
        low = q.lower()
        self.sh.event('sql', text=text.strip()[:1000], db=self.db or '', account=self.account)
        if not q:
            raise SqlError('ERROR 1065 (42000): Query was empty')
        for pattern, action in ASK:
            m = re.fullmatch(pattern, q, re.I | re.S)
            if m:
                return action(self, m)
        near = q.split(' ', 1)[-1] if low.split()[0] in ('select', 'show', 'drop', 'create', 'insert', 'update', 'delete', 'alter', 'use') else q
        raise SqlError("ERROR 1064 (42000): You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '%s' at line 1" % near[:80])

    # --- the answers -------------------------------------------------------
    def writable(self, what):
        if self.account == 'backup':
            raise SqlError("ERROR 1142 (42000): %s command denied to user 'backup'@'%s'" % (what, self.where))
        if len(self.layer) > 60:
            raise SqlError('ERROR 1114 (HY000): The table is full')

    def use(self, m):
        name = m[1].strip('`')
        if name not in self.bases():
            raise SqlError("ERROR 1049 (42000): Unknown database '%s'" % name[:60] if self.may(name) else "ERROR 1044 (42000): Access denied for user '%s'@'%s' to database '%s'" % (self.account, self.where, name[:60]))
        self.db = name
        return None, None, 'Database changed'

    def show_tables(self, m):
        db = (m[1] or self.db or '').strip('`')
        if not db:
            raise SqlError('ERROR 1046 (3D000): No database selected')
        return ['Tables_in_' + db], [[t] for t in self.tables(db)], ''

    def describe(self, m):
        columns, _, _, (db, t) = self.table(m[1])
        types = {c[0]: c for c in TABLES.get(db, {}).get(t, (0, []))[1]}
        return ['Field', 'Type', 'Null', 'Key', 'Default', 'Extra'], [[c, types.get(c, (c, 'text', ''))[1], 'NO', types.get(c, (c, 'text', ''))[2], 'NULL', 'auto_increment' if types.get(c, (0, 0, ''))[2] == 'PRI' and c.lower() in ('id', 'option_id') else ''] for c in columns], ''

    def select(self, m):
        cols, name, where, order, limit = m[1].strip(), m[2], m[3], m[4], m[5]
        if name.lower().startswith('information_schema.'):
            return self.about(name.split('.')[1].lower(), cols, where, limit)
        names, count, row, _ = self.table(name)
        skip, take = 0, 1000
        if limit:
            a = [int(x) for x in re.findall(r'\d{1,9}', limit)]
            skip, take = (a[0], a[1]) if len(a) > 1 and 'offset' not in limit.lower() else (a[1], a[0]) if len(a) > 1 else (0, a[0])
        test = self.condition(where, names) if where else None
        if re.fullmatch(r'count\s*\(.*\)(\s+as\s+\w+)?', cols, re.I):
            n = count if not test else sum(test(row(i)) for i in range(1, min(count, 1500) + 1))
            return [cols], [[n]], ''
        picked = names if cols == '*' else [c.strip().strip('`').split('.')[-1] for c in cols.split(',')]
        for c in picked:
            if c.lower() not in [n.lower() for n in names] and not CONSTANT.fullmatch(c):
                raise SqlError("ERROR 1054 (42S22): Unknown column '%s' in 'field list'" % c[:60])
        at = [None if CONSTANT.fullmatch(c) else [n.lower() for n in names].index(c.lower()) for c in picked]
        rows, take = [], min(take, 1000)
        down = bool(order and re.search(r'\bdesc\b', order, re.I))
        for i in range(count, 0, -1) if down else range(1, count + 1):
            r = row(i)
            if test is None or test(r):
                rows.append([c.strip("'") if k is None else r[k] for c, k in zip(picked, at)])
            if len(rows) >= skip + take or len(rows) == 0 and abs(i - (count if down else 1)) > 1500:
                break
        return [c.strip("'") for c in picked], rows[skip:skip + take], ''

    def condition(self, where, names):
        tests = []
        for bit in re.split(r'\band\b', where, flags=re.I)[:6]:
            m = re.fullmatch(r'\s*`?(\w+)`?\s*(=|!=|<>|>=|<=|>|<|\blike\b)\s*(?:\'([^\']*)\'|"([^"]*)"|(-?[\d.]+))\s*', bit, re.I)
            if not m:
                if certain(bit) is not None:
                    tests.append(lambda r, yes=certain(bit): yes)
                    continue
                raise SqlError("ERROR 1064 (42000): You have an error in your SQL syntax; check the manual that corresponds to your MariaDB server version for the right syntax to use near '%s' at line 1" % bit.strip()[:60])
            if certain(bit) is not None:
                tests.append(lambda r, yes=certain(bit): yes)
                continue
            if m[1].lower() not in [n.lower() for n in names]:
                raise SqlError("ERROR 1054 (42S22): Unknown column '%s' in 'where clause'" % m[1][:60])
            k, op, v = [n.lower() for n in names].index(m[1].lower()), m[2].lower(), next(x for x in m.groups()[2:] if x is not None)
            if op == 'like':
                rx = matcher('^' + re.escape(v).replace('%', '.*').replace('_', '.') + '$', re.I)
                tests.append(lambda r, k=k, rx=rx: bool(rx.search(str(r[k]))))
            else:
                num = lambda x: float(x) if re.fullmatch(r'-?\d{1,15}(\.\d{1,6})?', str(x)) else str(x).lower()

                def one(r, k=k, op=op, v=v):
                    a, b = num(r[k]), num(v)
                    a, b = (str(a), str(b)) if type(a) is not type(b) else (a, b)
                    return {'=': a == b, '!=': a != b, '<>': a != b, '>': a > b, '<': a < b, '>=': a >= b, '<=': a <= b}[op]
                tests.append(one)
        return lambda r: all(t(r) for t in tests)

    def about(self, name, cols, where, limit):
        """information_schema: the same list, counted, cut, or empty when nothing can match."""
        head, rows, note = self.schema(name, cols, where)
        if any(certain(b) is False for b in re.split(r'\band\b', where or '', flags=re.I)):
            rows = []
        if re.fullmatch(r'count\s*\(.*\)(\s+as\s+\w+)?', cols, re.I):
            return [cols], [[len(rows)]], note
        if CONSTANT.fullmatch(cols):
            head, rows = [cols.strip("'")], [[cols.strip("'")]] * len(rows)
        a = [int(x) for x in re.findall(r'\d{1,9}', limit or '')]
        skip, take = (0, 1000) if not a else (0, a[0]) if len(a) == 1 else (a[1], a[0]) if 'offset' in limit.lower() else (a[0], a[1])
        return head, rows[skip:skip + take], note

    def schema(self, name, cols, where):
        if name == 'schemata':
            return ['SCHEMA_NAME'], [[b] for b in self.bases()], ''
        rows = [(b, t) for b in self.bases() if b in TABLES or b not in SYSTEM for t in self.tables(b)]
        m = re.search(r"table_schema\s*=\s*(?:'(\w+)'|database\(\))", where or '', re.I)
        if m:
            rows = [r for r in rows if r[0] == (m[1] or self.db)]
        if name == 'columns':
            t = re.search(r"table_name\s*=\s*'(\w+)'", where or '', re.I)
            return ['TABLE_NAME', 'COLUMN_NAME'], [[y, c[0]] for b, y in rows if not t or t[1] == y for c in TABLES.get(b, {}).get(y, (0, []))[1]], ''
        both = 'schema' in cols.lower() or cols == '*'
        return ['TABLE_SCHEMA', 'TABLE_NAME'] if both else ['TABLE_NAME'], [list(r) if both else [r[1]] for r in rows], ''

    def values(self, m):
        out, names = [], []
        for bit in re.findall(r"(?:[^,()]|\([^()]*\))+", m[1])[:12]:
            k = bit.strip().lower()
            name = re.sub(r'\s+as\s+\w+$', '', k)
            fixed = {'version()': VERSION, '@@version': VERSION, 'user()': '%s@%s' % (self.account, self.where), 'current_user()': '%s@%s' % (self.account, self.where), 'database()': self.db or 'NULL', '@@hostname': self.sh.world.co.facts['db']['host'],
                     'now()': time.strftime('%F %T', time.gmtime(self.sh.now())), '@@datadir': '/var/lib/mysql/', '@@secure_file_priv': 'NULL', '@@version_compile_os': 'debian-linux-gnu', '@@plugin_dir': '/usr/lib/mysql/plugin/', 'connection_id()': 48211}
            f = re.fullmatch(r"load_file\s*\(\s*'([^']{1,200})'\s*\)", name)
            if f:
                node = self.sh.world.co.machine('db').disk.nodes.get(f[1])
                fixed[name] = node.text() if node is not None and node.kind == 'f' and node.mode & 4 and self.account == 'root' and '@@' not in node.text() else 'NULL'
            if name not in fixed and not re.fullmatch(r"-?\d+|'[^']*'", name):
                raise SqlError("ERROR 1054 (42S22): Unknown column '%s' in 'field list'" % name[:60] if re.fullmatch(r'[\w@.]+', name) else "ERROR 1305 (42000): FUNCTION %s does not exist" % name.split('(')[0][:60])
            names.append(bit.strip())
            out.append(fixed.get(name, name.strip("'")))
        return names, [out], ''

    def drop(self, m):
        self.writable('DROP')
        name, kind = m[3].replace('`', ''), m[1].lower()
        if kind in ('database', 'schema'):
            if name not in self.bases():
                raise SqlError("ERROR 1008 (HY000): Can't drop database '%s'; database doesn't exist" % name[:60])
            for t in self.tables(name):
                self.layer[(name, t)] = None
            self.layer[(name,)] = False
            self.db = None if self.db == name else self.db
        else:
            for t in name.split(',')[:20]:
                self.layer[self.table(t.strip())[3]] = None
        self.sh.delay += .12
        return None, 0, ''

    def create(self, m):
        self.writable('CREATE')
        name = m[3].replace('`', '')
        if m[1].lower() in ('database', 'schema'):
            self.layer[(name[:64],)] = True
            return None, 1, ''
        db, _, t = name.rpartition('.')
        if not (db or self.db):
            raise SqlError('ERROR 1046 (3D000): No database selected')
        self.layer[(db or self.db, t[:64])] = {'columns': [c.split()[0].strip('`')[:64] for c in re.split(r',(?![^()]*\))', m[4] or 'id int') if c.split()][:20], 'rows': []}
        return None, 0, ''

    def insert(self, m):
        self.writable('INSERT')
        names, count, row, key = self.table(m[1])
        mine = self.layer.get(key)
        rows = [[a or b or c for a, b, c in re.findall(r"'((?:[^'\\]|\\.)*)'|\"([^\"]*)\"|([\w.+-]+)", v)][:20] for v in re.findall(r"\(((?:'(?:[^'\\]|\\.)*'|[^()'])*)\)", m[3])[:20]]
        if isinstance(mine, dict) and len(mine['rows']) < 50:
            mine['rows'] += [(r + [''] * len(names))[:len(names)] for r in rows]
        return None, max(1, len(rows)), ''

    def change(self, m):
        self.writable('UPDATE')
        names, count, row, key = self.table(m[1] or m[2])
        where = m[3]
        if m[2] and not where:                   # delete from t
            self.layer[key] = {'columns': names, 'rows': []}
        self.sh.delay += .1
        return None, count if not where else 1, ''

    def variables(self, m):
        rows = [['datadir', '/var/lib/mysql/'], ['general_log', 'OFF'], ['general_log_file', 'db-01.log'], ['have_ssl', 'DISABLED'], ['hostname', self.sh.world.co.facts['db']['host']], ['plugin_dir', '/usr/lib/mysql/plugin/'], ['port', '3306'],
                ['secure_file_priv', ''], ['version', VERSION], ['version_comment', 'Debian 11'], ['version_compile_machine', 'x86_64'], ['version_compile_os', 'debian-linux-gnu']]
        rx = matcher('^' + re.escape(m[1]).replace('%', '.*') + '$', re.I) if m[1] else None
        return ['Variable_name', 'Value'], [r for r in rows if not rx or rx.search(r[0])], ''


ID = r'(`?[\w.`$-]+`?)'
ASK = [
    (r'(?:use|\\u) ' + ID, Database.use),
    (r'show (?:databases|schemas)(?: like .*)?', lambda d, m: (['Database'], [[b] for b in d.bases()], '')),
    (r'show (?:full )?tables(?: (?:from|in) ' + ID + ')?(?: like .*)?', Database.show_tables),
    (r'(?:describe|desc|explain|show (?:full )?(?:columns|fields) (?:from|in)) ' + ID, Database.describe),
    (r"show (?:global |session )?variables(?: (?:like|where variable_name ?=) ?['\"]([^'\"]*)['\"])?", Database.variables),
    (r'show (?:full )?processlist', lambda d, m: (['Id', 'User', 'Host', 'db', 'Command', 'Time', 'State', 'Info', 'Progress'], [[48190, 'portal', d.sh.world.co.facts['web']['ip'] + ':48122', 'portal', 'Sleep', 12, '', 'NULL', '0.000'], [48211, d.account, d.where, d.db or 'NULL', 'Query', 0, 'starting', 'show processlist', '0.000']], '')),
    (r'show grants.*', lambda d, m: (['Grants for %s@%s' % (d.account, d.where)], [['GRANT ALL PRIVILEGES ON *.* TO `root`@`localhost` WITH GRANT OPTION']] if d.account == 'root' else [['GRANT SELECT, LOCK TABLES ON *.* TO `backup`@`%s%%`' % d.sh.world.co.net]] if d.account == 'backup' else [
        ['GRANT ALL PRIVILEGES ON `%s`.* TO `%s`@`%s%%`' % (b, d.account, d.sh.world.co.net)] for b in ACCOUNTS[d.account][1]], '')),
    (r'show (?:status|engines|plugins|warnings|errors|master status|slave status|triggers|events).*', lambda d, m: (None, None, 'Empty set (0.000 sec)')),
    (r'select (?:distinct )?(.+?) from ([\w.`$-]+)(?: (?:as )?\w)?(?: where (.+?))?(?: order by (.+?))?(?: limit ([\d, ]+(?:offset \d+)?))?', Database.select),
    (r'select (.+)', Database.values),
    (r'drop (database|schema|table|view)( if exists)? ([\w.`$, -]+)', Database.drop),
    (r'create (database|schema|table)( if not exists)? ' + ID + r'\s*(?:\((.*)\))?.*', Database.create),
    (r'insert (?:ignore )?into ' + ID + r'\s*(\([^)]*\))?\s*values?\s*(.+)', Database.insert),
    (r'(?:update ' + ID + r' set .+?|(?:delete from|truncate(?: table)?) ' + ID + r')(?: where (.+))?', Database.change),
    (r'(?:grant|revoke|create user|drop user|alter user|set password|flush|set|start|commit|begin|rollback|alter|lock|unlock|optimize|analyze|reset|kill|install)\b.*', lambda d, m: (None, 0, '')),
]


def picture(columns, rows, message, seconds, boxed=True):
    """The answer the way the mysql program prints it."""
    if columns is None:
        return (message if message else 'Query OK, %d row%s affected (%.3f sec)' % (rows or 0, '' if rows == 1 else 's', seconds)) + '\n' if boxed else ''
    text = [[str(c).replace('\n', '\\n' if not boxed else '\n') for c in r] for r in rows]
    if not boxed:
        return ''.join('\t'.join(r) + '\n' for r in [columns] + text) if rows else ''
    if not rows:
        return 'Empty set (%.3f sec)\n' % seconds
    wide = [max(len(columns[i]), *(max(map(len, r[i].split('\n'))) for r in text)) for i in range(len(columns))]
    bar = '+' + '+'.join('-' * (n + 2) for n in wide) + '+\n'
    right = [all(re.fullmatch(r'-?[\d.]+', r[i]) for r in text) for i in range(len(columns))]
    line = lambda r, head=False: '|' + '|'.join(' ' + (c.rjust(n) if x and not head else c.ljust(n)) + ' ' for c, n, x in zip(r, wide, right)) + '|\n'
    return bar + line(columns, True) + bar + ''.join(line(r) for r in text) + bar + '%d row%s in set (%.3f sec)\n' % (len(rows), 's' * (len(rows) > 1), seconds)


def ask(db, text, boxed=True):
    try:
        columns, rows, message = db.run(text)
        return picture(columns, rows, message, (len(rows) if isinstance(rows, list) else 3) / 4000, boxed)
    except SqlError as e:
        return str(e) + '\n'


def enter(sh, account, password, socket):
    """May this account come in? Returns an error text or None."""
    co = sh.world.co
    if account in ACCOUNTS and (account == 'root') == socket or account in ACCOUNTS and account != 'root':
        if account == 'root' and socket and sh.uid == 0 and not password:
            return None
        shown = co.came_from(password or '')
        good = bool(password) and (password == co.secret(ACCOUNTS[account][0], sh.ip) or bool(shown and shown[0] == ACCOUNTS[account][0]))
        sh.event('inside-login', to='MariaDB', user=account, password=(password or '')[:128], ok=good)
        if good:
            return None
    return "ERROR 1045 (28000): Access denied for user '%s'@'%s' (using password: %s)\n" % (account[:40], 'localhost' if socket else sh.world.host, 'YES' if password else 'NO')


@program('mysql', 'mariadb', 'mysqldump', 'mysqladmin', on='files web db gpu nowhere')
def mysql(sh, args, io):
    flags, rest, given = {}, [], None
    i = 1
    while i < len(args):                         # -p has its own rule: the password must stick to it
        a = args[i]
        if a[:2] == '-p' or a.startswith('--password'):
            given = a.partition('=')[2] if a[:2] == '--' else a[2:]
        elif a[:2] in ('-h', '-u', '-e', '-D', '-P', '-S') and a[:2] != '--':
            flags[a[1]] = a[2:] or (args[i + 1] if i + 1 < len(args) else '')
            i += 0 if a[2:] else 1
        elif a[:2] == '--':
            k, _, v = a[2:].partition('=')
            flags[{'host': 'h', 'user': 'u', 'execute': 'e', 'database': 'D'}.get(k, k)] = v or True
        elif a[:1] == '-':
            flags.update(dict.fromkeys(a[1:], True))
        else:
            rest.append(a)
        i += 1
    host, account = str(flags.get('h', 'localhost')), str(flags.get('u', sh.user))
    role = sh.world.co.role_of(host) if host not in ('localhost', '127.0.0.1') else sh.world.role
    if 'V' in flags or 'version' in flags:
        io.out('mysql  Ver 15.1 Distrib %s, for debian-linux-gnu (x86_64) using  EditLine wrapper\n' % VERSION[:15])
        return 0
    if role != 'db':
        if role is None:
            sh.event('outward', tool='mysql', target=host[:200])
            sh.delay += 6
            io.err("ERROR 2002 (HY000): Can't connect to MySQL server on '%s' (115)\n" % host[:80])
        else:
            io.err("ERROR 2002 (HY000): Can't connect to local MySQL server through socket '/var/run/mysqld/mysqld.sock' (2)\n" if host == 'localhost' else "ERROR 2003 (HY000): Can't connect to MySQL server on '%s' (111)\n" % host)
        return 1
    config = sh.layer.raw(sh.home + '/.my.cnf')
    if given is None and config is not None and (m := re.search(r'^password=(.*)$', sh.opened(sh.home + '/.my.cnf', config), re.M)):
        given = m[1]
    socket = sh.world.role == 'db' and host == 'localhost'
    if given == '' and sh.live(io):
        from .apps import mysql_login
        sh.app = mysql_login(sh, account, socket, flags, rest)
        return 0
    why = enter(sh, account, given, socket)
    if why:
        io.err(why)
        return 1
    db = Database(sh, account)
    if args[0] == 'mysqldump':
        names = list(TABLES) if 'all-databases' in flags or 'A' in flags else rest[:1]
        sh.event('sql', text=' '.join(args)[:300], db='', account=account)
        for n in names:
            io.out(sh.world.co.reveal(dump(sh.world.co, n), sh.ip)[0] if n in TABLES else '')
        return 0
    start = str(flags.get('D') or (rest[0] if rest else ''))
    if start:
        text = ask(db, 'use ' + start)
        if text[:5] == 'ERROR':
            io.err(text)
            return 1
    text = str(flags['e']) if 'e' in flags else '' if io.stdin.keys else io.stdin.all()
    if not text and sh.live(io):
        from .apps import mysql_prompt
        sh.app = mysql_prompt(sh, db)
        return 0
    for q in split(text):
        answer = ask(db, q, sh.tty and io.o is sh.normal)
        if 'v' not in flags and answer[:5] != 'ERROR':           # with -e there is no "2 rows in set"
            answer = re.sub(r'(?m)^(?:\d+ rows? in set|Query OK|Empty set).*\n?', '', answer).rstrip('\n')
            answer += '\n' * bool(answer)
        (io.err if answer[:5] == 'ERROR' else io.out)(answer)
        if answer[:5] == 'ERROR':
            return 1


def split(text):
    return [q for q in re.findall(r"(?:'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"|[^;'\"])+", text[:20000]) if q.strip()][:60]


def dump(co, name):
    """The start of a mysqldump file."""
    out = ['-- MariaDB dump 10.19  Distrib %s, for debian-linux-gnu (x86_64)\n--\n-- Host: db-01    Database: %s\n-- ------------------------------------------------------\n-- Server version\t%s\n\n' % (VERSION[:15], name, VERSION)]
    for t, (count, columns, make) in TABLES.get(name, {}).items():
        out.append('DROP TABLE IF EXISTS `%s`;\nCREATE TABLE `%s` (\n%s\n) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;\n' % (t, t, ',\n'.join('  `%s` %s NOT NULL' % c[:2] for c in columns)))
        rows = [make(random.Random('%s:%s:%s:%d' % (co.seed, name, t, i)), i) for i in range(1, min(count, 40) + 1)]
        out.append('INSERT INTO `%s` VALUES %s;\n\n' % (t, ','.join('(%s)' % ','.join(str(v) if isinstance(v, int) else "'%s'" % v for v in r) for r in rows)))
    return ''.join(out)


# --- redis -------------------------------------------------------------------

KEYS = {'laravel_cache:rates:eur': '1.0874', 'laravel_cache:trucks:online': '19', 'laravel_database_sessions:4f1c': 'a:3:{s:6:"_token";s:40:"Yw3kq0Zr7cVhT1mJx8Ne5bUoPzAqLs2DkRtFvXy";}', 'horizon:status': 'running'}


def redis(sh, words):
    if not words:
        return ''
    mine = sh.layer.sql.setdefault(('redis',), {})
    data = {k: v for k, v in {**KEYS, **mine}.items() if v is not None}
    c, rest = words[0].lower(), [w.strip('"\'') for w in words[1:]]
    sh.event('sql', text=' '.join(words)[:500], db='redis', account='')
    if c == 'ping':
        return 'PONG\n'
    if c == 'keys':
        names = [k for k in data if matcher('^' + re.escape((rest or ['*'])[0]).replace(r'\*', '.*') + '$').search(k)]
        return ''.join('%d) "%s"\n' % (i, k) for i, k in enumerate(names, 1)) or '(empty list or set)\n'
    if c == 'get':
        return '"%s"\n' % data[rest[0]] if rest and rest[0] in data else '(nil)\n'
    if c == 'set' and len(rest) > 1 and len(mine) < 50:
        mine[rest[0][:200]] = ' '.join(rest[1:])[:2000]
        return 'OK\n'
    if c in ('del', 'unlink'):
        n = sum(k in data for k in rest)
        mine.update({k: None for k in rest[:50]})
        return '(integer) %d\n' % n
    if c in ('flushall', 'flushdb'):
        mine.update({k: None for k in data})
        return 'OK\n'
    if c == 'dbsize':
        return '(integer) %d\n' % len(data)
    if c == 'info':
        return '# Server\nredis_version:5.0.7\nredis_mode:standalone\nos:Linux %s x86_64\nprocess_id:%d\ntcp_port:6379\nuptime_in_seconds:%d\n\n# Keyspace\ndb0:keys=%d,expires=1,avg_ttl=0\n' % (sh.world.system.kernel, sh.world.pid_of('redis-server'), sh.now() - sh.boot(), len(data))
    if c == 'config':
        return 'OK\n' if rest[:1] and rest[0].lower() == 'set' else '1) "dir"\n2) "/var/lib/redis"\n'
    if c in ('save', 'bgsave', 'auth', 'select', 'slaveof', 'replicaof'):
        return 'OK\n' if c != 'auth' else '(error) ERR Client sent AUTH, but no password is set\n'
    return "(error) ERR unknown command `%s`, with args beginning with: \n" % words[0][:40]


