"""Who may log in, and with which password: one truth for everybody.

On a real server a new password works from every address, and the old one
stops for every address. Attackers know that. One of them changed a password
here and then came back from three other addresses to check it. So the changes
live in this file, not in the pocket of the visitor who made them.

But one attacker must not be able to close the door for all the others, or we
would never see anybody again. So there are limits:

  - A new password closes only the old passwords that its maker, or the same
    gang (ring.py), can know. They are the only ones who could check it. A
    stranger who guesses another weak password still gets in.
  - For strangers an old password opens again after a day, as if the owner of
    the server had put it back. For its maker it stays closed.
  - One visit and one address can change only so many passwords for everybody.
    After that a change is real for the address that made it, and nobody else.

We never keep a password here, only a keyed hash of it.
"""
import base64
import collections
import hashlib
import hmac
import re
import time

HOLD = 86400                         # seconds an old password stays closed for strangers
KEEP = 10 * 86400                    # seconds we remember a change
CHANGES = 6                          # changes we remember for one user
EACH_VISIT, EACH_DAY = 6, 20         # changes for everybody, by one visit and by one address
MOST, OPENED = 60, 400               # users we remember, passwords that opened a door
FIRST = '?'                          # we saw only a hash of the password: the first one they use is right


def hash_like(mark, user):
    """What /etc/shadow shows for it: it looks right, and nobody can turn it back into anything."""
    raw = hashlib.sha512(('%s:%s' % (mark, user)).encode('utf-8', 'surrogateescape')).digest()
    text = base64.b64encode(raw + raw[:8], b'./').decode()
    return '$6$%s$%s' % (text[86:94], text[:86])


class Accounts:
    def __init__(self, seed, same=lambda a, b: a == b):
        self.seed, self.same = seed, same            # same(ip, ip): are these two one gang?
        self.changes = {}                            # (machine, user) -> [{'h', 'ip', 'visit', 't'}, ...], the newest last
        self.opened = collections.OrderedDict()      # (machine, user, hash) -> [last time, {addresses}]
        self.spent = {}                              # visit or address -> [day, changes]

    def mark(self, role, user, password):
        return hmac.new(self.seed.encode(), ('%s\0%s\0%s' % (role, user, password)).encode('utf-8', 'surrogateescape'), hashlib.sha256).hexdigest()[:32]

    def of(self, role, user):
        """The changes that still count, or nothing."""
        old = self.changes.get((role, user))
        if old and time.time() - old[-1]['t'] > KEEP:
            del self.changes[role, user]
            return []
        return old or []

    def may(self, visit, ip):
        """Is this change for everybody, or did they make too many already?"""
        day = int(time.time() // 86400)
        if len(self.spent) > 4000:
            self.spent.clear()
        for who, most in ((visit, EACH_VISIT), (ip, EACH_DAY)):
            if self.spent.get(who, (day, 0))[0] == day and self.spent.get(who, (day, 0))[1] >= most:
                return False
        for who in {visit, ip}:
            old = self.spent.get(who, (day, 0))
            self.spent[who] = (day, old[1] + 1 if old[0] == day else 1)
        return True

    def change(self, role, user, password, ip, visit):
        """Somebody gives this user a new password. True when it counts for everybody.
        None as password: they gave us a hash, and we cannot look inside a hash."""
        user = user[:32]
        if not self.may(visit, ip):
            return False
        while len(self.changes) >= MOST and (role, user) not in self.changes:
            self.changes.pop(min(self.changes, key=lambda k: self.changes[k][-1]['t']))
        row = self.changes.setdefault((role, user), [])
        row.append({'h': FIRST if password is None else self.mark(role, user, password), 'ip': ip, 'visit': visit, 't': time.time()})
        del row[:-CHANGES]
        return True

    def drop(self, role, user):
        """The user is gone."""
        return self.changes.pop((role, user), None)

    def was_opened(self, role, user, password, ip):
        """This password opened the door from this address. When it is changed, it must stop."""
        key = role, user[:32], self.mark(role, user[:32], password)
        old = self.opened.pop(key, None) or [0, set()]
        self.opened[key] = [time.time(), set(list(old[1])[-7:]) | {ip}]
        while len(self.opened) > OPENED:
            self.opened.popitem(last=False)

    def says(self, role, user, password, ip):
        """True: right. False: it was right, but somebody changed it. None: we do not know this one."""
        user = user[:32]
        changes = self.of(role, user)
        if not changes:
            return None
        h, last, now = self.mark(role, user, password), changes[-1], time.time()
        if last['h'] == FIRST and len(password) > 3:
            last['h'] = h
        if last['h'] == h:
            return True
        if any(c['h'] == h for c in changes):
            return False
        when, who = self.opened.get((role, user, h), (0, ()))
        for c in changes:
            if when < c['t'] and any(self.same(c['ip'], a) for a in who) and (now - c['t'] < HOLD or self.same(c['ip'], ip)):
                return False
        return None

    def made_by(self, role, user):
        """(address, visit, time) of the last change, for the log."""
        changes = self.of(role, user)
        return (changes[-1]['ip'], changes[-1]['visit'], changes[-1]['t']) if changes else None

    # --- to the storage program, and back ----------------------------------------
    def state(self):
        return {'changes': [[role, user, row] for (role, user), row in self.changes.items()],
                'opened': [[role, user, h, round(t), sorted(who)] for (role, user, h), (t, who) in list(self.opened.items())[-200:]]}

    def load(self, data):
        """Nothing in it is trusted: every field is made clean again."""
        now = time.time()
        word = lambda x, rx: x if isinstance(x, str) and re.fullmatch(rx, x) else None
        when = lambda t: min(max(0, t), now) if isinstance(t, (int, float)) and t == t else 0
        address = r'[0-9a-fA-F.:]{2,45}'
        for role, user, rows in data.get('changes', [])[:MOST]:
            good = [{'h': r['h'], 'ip': r['ip'], 'visit': word(r.get('visit'), r'\w{0,16}') or '', 't': when(r.get('t'))} for r in rows[-CHANGES:]
                    if word(r.get('h'), r'[0-9a-f]{32}|\?') and word(r.get('ip'), address)]
            if good and word(role, r'\w{1,12}') and word(user, r'[^\x00-\x1f:/]{1,32}'):
                self.changes[role, user] = good
        for role, user, h, t, who in data.get('opened', [])[:OPENED]:
            if word(role, r'\w{1,12}') and word(user, r'[^\x00-\x1f:/]{1,32}') and word(h, r'[0-9a-f]{32}'):
                self.opened[role, user, h] = [when(t), {a for a in who[:8] if word(a, address)}]
