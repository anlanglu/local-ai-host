"""Messages between friends: people with a key on this host write to each other, end to end encrypted.

The host is the only thing everyone shares, so messages pass through it, and only pass: it gets them
locked (by the sender's device, for the friend's), can't open them, and deletes them KEEP_DAYS after
they were sent. The lasting copy is on each person's home base, or in their browser or app without one.

The locks are the devices' business (testkit/friends/PROTOCOL.md; SECURITY.md "Messages between friends").
Every request carries the Local AI key, so nothing about them is made from it: a person's first
device makes a secret of its own and gives the host the public half (`pub`); their other devices get the
secret from one of theirs, through the host but locked, after the person tapped matching pictures
("devices" below). The host only checks shapes, counts and sizes.

People connect with a private friend link: one of them makes a code (one use, LINK_DAYS), sends it
any way they like, and the other opens it. There is no list of who has a key, and no search. The host
never gets the code: only `look`, made from it, to find the link by, and what the two devices prove to
each other with it (a `bond`), which each device checks itself. A host that swapped a public key would be found out.

A person is a key's entry in router-keys.json under an id of its own ("f_..."), which follows a
replaced key (the entry's "replaced" hashes say it is the same person; rekey()) and a renamed one (the
same hash). A new key that gets an old name is a new person.

Someone unwanted can be blocked (ends the friendship; neither can connect with the other again until whoever
blocked lifts it, and the blocked person isn't told) and reported. A report goes to the host's owner, who
decides about keys here: the person's reason, and only the messages they chose to show, as their own device opened
them. The host keeps a report REPORT_DAYS; the other person never learns of it from the host.

What the host knows (~/.local_ai/friends.db, 0600): who is connected with whom, who blocked whom, reports, and each
message's time, size, direction and number of files. Never logged: any of that.

Every change that concerns someone gets the next number of one counter: `seq` for a message (or a
deletion), `rev` for their list of friends (and for a device being added). A device asks for everything
after the last number it saw and is answered at once when there is something, else after `wait` seconds.
`epoch` names the file: when it differs from the one a device saw, the numbers started over.

Ending a friendship: whoever does it is `removed` from it (their copies go, here at once and on their
devices and home base when those see it in the list), for the other it has `ended`: they can still read
what they have, and remove it too. Someone who starts over (all their devices are lost) has `ended` theirs.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import secrets
import sqlite3
import threading
import time
from pathlib import Path

KEEP_DAYS = 30
LINK_DAYS = 7
LINKS_MAX = 10                          # open links per person
FRIENDS_MAX = 100
TEXT_MAX = 20_000                       # characters a person writes (the devices keep to it: the host can't tell)
BOX_MAX = 2 * 1024 * 1024               # a message without its files, locked
BONDS_MAX = 20                          # of one friendship: every time the two connected
FILES_MAX = 12
FILES_BYTES = 11 * 1024 * 1024          # one message's files (the router takes 16 MB of JSON)
MAILBOX_BYTES = 1024 ** 3               # one person's copies, everything of 30 days
PAIR_BYTES = 400 * 1024 ** 2            # of those, what one friend may have put there
RATE, RATE_S = 60, 600                  # messages one person may send, in this many seconds
WAIT_MAX = 25
WAITERS = 16                            # of one person's devices waiting at once; more are answered at once
BATCH, BATCH_BYTES = 100, 4 * 1024 * 1024   # one answer to "what is new"
ADD_S = 600                             # adding a device has to be done in this time
ADDS_OPEN, ADDS_HOUR = 3, 12            # of one person
REASONS = ("spam", "harassment", "sexual", "violence", "illegal", "other")
REPORTS_DAY = 10                        # one person's
REPORT_DAYS = 90
SHOWN_MAX, SHOWN_TEXT = 20, 4000        # messages in a report, and how much of each
HEX32_RE = re.compile(r"^[0-9a-f]{64}$")        # a public key, a proof
NONCE_RE = re.compile(r"^[0-9a-f]{32}$")
BOND_RE = re.compile(r"^[0-9a-f]{16}$")
ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
PID_RE = re.compile(r"^f_[0-9a-f]{16}$")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
BIDI_RE = re.compile("[\u200e\u200f\u202a-\u202e\u2066-\u2069]")

SCHEMA = """
CREATE TABLE IF NOT EXISTS people (pid TEXT PRIMARY KEY, name TEXT, hash TEXT, pub TEXT, rev INTEGER DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS people_hash ON people (hash);
CREATE TABLE IF NOT EXISTS links (id TEXT PRIMARY KEY, look TEXT UNIQUE, pid TEXT, made REAL, exp REAL,
                                  name TEXT, pub TEXT, mac TEXT, keep TEXT);
CREATE TABLE IF NOT EXISTS friends (pid TEXT, other TEXT, since INTEGER, read INTEGER DEFAULT 0,
                                    ended INTEGER DEFAULT 0, removed INTEGER DEFAULT 0, bonds TEXT DEFAULT '[]',
                                    PRIMARY KEY (pid, other));
CREATE TABLE IF NOT EXISTS msgs (seq INTEGER, id TEXT, pid TEXT, peer TEXT, mine INTEGER, at INTEGER,
                                 gone INTEGER DEFAULT 0, size INTEGER DEFAULT 0, bond TEXT, body BLOB, PRIMARY KEY (pid, id));
CREATE INDEX IF NOT EXISTS msgs_seq ON msgs (pid, seq);
CREATE INDEX IF NOT EXISTS msgs_peer ON msgs (pid, peer, at);
CREATE TABLE IF NOT EXISTS files (pid TEXT, id TEXT, n INTEGER, body BLOB, PRIMARY KEY (pid, id, n));
CREATE TABLE IF NOT EXISTS blocks (pid TEXT, other TEXT, at INTEGER, PRIMARY KEY (pid, other));
CREATE TABLE IF NOT EXISTS reports (id TEXT PRIMARY KEY, pid TEXT, other TEXT, name TEXT, about TEXT, at INTEGER,
                                    reason TEXT, note TEXT, shown TEXT);
CREATE TABLE IF NOT EXISTS counter (n INTEGER, epoch TEXT);
"""


class FriendsError(Exception):
    def __init__(self, status: int, message: str, kind: str = "invalid_request_error"):
        super().__init__(message)
        self.status, self.message, self.kind = status, message, kind


def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def label_of(s) -> str:
    """What a device calls itself while it is being added."""
    s = BIDI_RE.sub("", CTRL_RE.sub("", s if isinstance(s, str) else "")).replace("\n", " ").replace("\t", " ").strip()
    return s[:60] or "?"


def shape(rx, v, what: str) -> str:
    if not isinstance(v, str) or not rx.match(v):
        raise FriendsError(400, "%s is missing or malformed" % what)
    return v


def unbox(v, limit: int, what: str) -> bytes:
    """Something locked, as it comes in JSON. 29 bytes: a nonce, a tag and at least one byte."""
    try:
        d = base64.b64decode((v if isinstance(v, str) else "").encode("ascii"), validate=True)
    except (binascii.Error, ValueError):
        raise FriendsError(400, "%s is not base64" % what) from None
    if len(d) < 29:
        raise FriendsError(400, "%s is missing" % what)
    if len(d) > limit:
        raise FriendsError(413, "%s is too big" % what, "payload_too_large")
    return d


def bond_id(a: str, b: str) -> str:
    """The name of what two public keys share: which of a friendship's bonds a message is locked with."""
    return sha("\n".join(["bond"] + sorted((a, b))))[:16]


class Friends:
    def __init__(self, path: Path, entries):
        """entries() -> {key name: its router-keys.json entry} (KeyStore.names)."""
        self.entries = entries
        self.lock = threading.RLock()
        self.news = threading.Condition(self.lock)
        self.waiting: dict = {}         # pid -> devices waiting for news right now (WAITERS)
        self.sent: dict = {}            # pid -> times of its last messages (RATE)
        self.adds: dict = {}            # a device being added, by id; only in memory, ADD_S at most
        self.added: dict = {}           # pid -> times (ADDS_HOUR)
        self.swept = 0.0
        path = Path(path)
        path.parent.mkdir(parents=True, exist_ok=True)
        os.close(os.open(str(path), os.O_RDWR | os.O_CREAT, 0o600))
        os.chmod(path, 0o600)
        self.db = sqlite3.connect(str(path), check_same_thread=False, isolation_level=None)
        self.db.execute("PRAGMA secure_delete = ON")
        self.db.executescript(SCHEMA)
        if self.db.execute("SELECT count(*) FROM counter").fetchone()[0] == 0:
            self.db.execute("INSERT INTO counter VALUES (0, ?)", (secrets.token_hex(6),))
        self.epoch = self.one("SELECT epoch FROM counter")[0]    # another file: devices start over from 0

    # -- small things -------------------------------------------------------------------

    def tx(self):
        """`with self.tx():` one transaction under the lock."""
        return _Tx(self)

    def next(self) -> int:
        self.db.execute("UPDATE counter SET n = n + 1")
        return self.db.execute("SELECT n FROM counter").fetchone()[0]

    def bump(self, *pids) -> None:
        for p in pids:
            self.db.execute("UPDATE people SET rev = ? WHERE pid = ?", (self.next(), p))

    def one(self, sql: str, *args):
        return self.db.execute(sql, args).fetchone()

    # -- who ----------------------------------------------------------------------------

    def person(self, name: str, raw_key: str) -> str:
        """The caller's id; made the first time they use this. Only a key of a person has one."""
        if name in ("admin", "no-auth", "local") or not raw_key:
            raise FriendsError(403, "messages need a person's own key", "forbidden")
        h = sha(raw_key)
        with self.lock:
            row = self.one("SELECT pid, name FROM people WHERE hash = ?", h)
            if row and row[1] == name:
                return row[0]
        with self.tx():
            row = self.one("SELECT pid, name FROM people WHERE hash = ?", h)
            if row:                     # the owner renamed the key
                if row[1] != name:
                    self.db.execute("UPDATE people SET name = ? WHERE pid = ?", (name, row[0]))
                    self.tell_friends(row[0])
                return row[0]
            old = (self.entries().get(name) or {}).get("replaced") or []
            for pid, was in self.db.execute("SELECT pid, hash FROM people WHERE name = ?", (name,)).fetchall():
                if any(hmac.compare_digest(str(x), was) for x in old):
                    self.db.execute("UPDATE people SET hash = ? WHERE pid = ?", (h, pid))     # replaced where rekey() did not run
                    return pid
            pid = "f_" + secrets.token_hex(8)
            self.db.execute("INSERT INTO people (pid, name, hash) VALUES (?, ?, ?)", (pid, name, h))
            return pid

    def pub_of(self, pid: str):
        row = self.one("SELECT pub FROM people WHERE pid = ?", pid)
        return row[0] if row else None

    def set_pub(self, pid: str, pub, start_over) -> dict:
        """The public half of the person's secret, from their first device. Another one later only when they
        start over: every friendship ends then (what the friends have stays), and new links connect them again."""
        shape(HEX32_RE, pub, "pub")
        with self.tx():
            had = self.pub_of(pid)
            if had and had != pub:
                if start_over is not True:
                    raise FriendsError(409, "your messages with friends are set up on another device", "conflict")
                others = [r[0] for r in self.db.execute("SELECT other FROM friends WHERE pid = ?", (pid,))]
                self.db.execute("UPDATE friends SET ended = 1 WHERE pid = ? OR other = ?", (pid, pid))
                self.db.execute("DELETE FROM links WHERE pid = ?", (pid,))
                self.adds = {k: v for k, v in self.adds.items() if v["pid"] != pid}
                self.bump(*others)
            if had != pub:
                self.db.execute("UPDATE people SET pub = ? WHERE pid = ?", (pub, pid))
                self.bump(pid)
        return {"pub": pub}

    def tell_friends(self, pid: str) -> None:
        self.bump(pid, *[r[0] for r in self.db.execute("SELECT other FROM friends WHERE pid = ?", (pid,))])

    def alive(self, pid: str) -> bool:
        """Whether this person's key still works (not removed, not disabled)."""
        row = self.one("SELECT hash FROM people WHERE pid = ?", pid)
        return bool(row) and any(isinstance(m, dict) and not m.get("disabled")
                                 and hmac.compare_digest(str(m.get("hash", "")), row[0])
                                 for m in self.entries().values())

    def name_of(self, pid: str) -> str:
        row = self.one("SELECT name FROM people WHERE pid = ?", pid)
        return row[0] if row else ""

    def need_friend(self, pid: str, other: str) -> None:
        if not PID_RE.match(str(other)) or not self.one("SELECT 1 FROM friends WHERE pid = ? AND other = ? AND ended = 0 AND removed = 0", pid, other):
            raise FriendsError(404, "you aren't connected with this person any more", "not_found")

    # -- links ---------------------------------------------------------------------------

    def link_make(self, pid: str, b: dict) -> dict:
        t, look = time.time(), shape(HEX32_RE, b.get("look"), "look")
        pub, mac = shape(HEX32_RE, b.get("pub"), "pub"), shape(HEX32_RE, b.get("mac"), "mac")
        keep = base64.b64encode(unbox(b.get("keep"), 200, "keep")).decode()
        with self.tx():
            if self.pub_of(pid) != pub:
                raise FriendsError(409, "your messages with friends are set up on another device", "conflict")
            self.db.execute("DELETE FROM links WHERE exp < ?", (t,))
            if self.one("SELECT count(*) FROM links WHERE pid = ?", pid)[0] >= LINKS_MAX:
                raise FriendsError(429, "you have %d unused friend links: cancel one first" % LINKS_MAX, "rate_limited")
            if self.one("SELECT 1 FROM links WHERE look = ?", sha(look)):
                raise FriendsError(409, "this link exists already", "conflict")
            lid = "l_" + secrets.token_hex(8)
            self.db.execute("INSERT INTO links VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (lid, sha(look), pid, t, t + LINK_DAYS * 86400, self.name_of(pid), pub, mac, keep))
        return {"id": lid, "expires": int((t + LINK_DAYS * 86400) * 1000)}

    def links(self, pid: str) -> list:
        with self.lock:
            return [{"id": r[0], "made": int(r[1] * 1000), "expires": int(r[2] * 1000)} for r in self.db.execute(
                "SELECT id, made, exp FROM links WHERE pid = ? AND exp > ? ORDER BY made", (pid, time.time()))]

    def link_cancel(self, pid: str, lid: str) -> None:
        with self.tx():
            if not self.db.execute("DELETE FROM links WHERE pid = ? AND id = ?", (pid, lid)).rowcount:
                raise FriendsError(404, "no such link (it may have been used)", "not_found")

    def _link(self, look) -> tuple:
        """(id, maker, name, pub, mac, keep)"""
        row = None
        if isinstance(look, str) and HEX32_RE.match(look):
            row = self.one("SELECT id, pid, name, pub, mac, keep FROM links WHERE look = ? AND exp > ?", sha(look), time.time())
        if not row or not self.alive(row[1]):
            raise FriendsError(404, "this friend link was used already, cancelled or has expired: ask for a new one",
                               "not_found")
        return row

    def _friends(self, pid: str, other: str) -> bool:
        return bool(self.one("SELECT 1 FROM friends WHERE pid = ? AND other = ? AND ended = 0 AND removed = 0", pid, other))

    def link_look(self, pid: str, look) -> dict:
        with self.lock:
            _, maker, name, pub, mac, _ = self._link(look)
            return {"id": maker, "name": name, "pub": pub, "mac": mac, "you": maker == pid,
                    "friend": maker if self._friends(pid, maker) else None}

    def link_accept(self, pid: str, b: dict) -> dict:
        t = int(time.time() * 1000)
        pub, mac = shape(HEX32_RE, b.get("pub"), "pub"), shape(HEX32_RE, b.get("mac"), "mac")
        keep = base64.b64encode(unbox(b.get("keep"), 200, "keep")).decode()
        with self.tx():
            lid, maker, name, mpub, mmac, mkeep = self._link(b.get("look"))
            if maker == pid:
                raise FriendsError(400, "this is your own friend link: send it to someone else")
            if self.one("SELECT 1 FROM blocks WHERE pid = ? AND other = ?", pid, maker):
                raise FriendsError(409, "you blocked this person: unblock them first", "blocked")
            if self.one("SELECT 1 FROM blocks WHERE pid = ? AND other = ?", maker, pid):       # they aren't told
                raise FriendsError(404, "this friend link was used already, cancelled or has expired: ask for a new one", "not_found")
            if self.pub_of(pid) != pub or self.pub_of(maker) != mpub:
                raise FriendsError(409, "your messages with friends are set up on another device", "conflict")
            if not self._friends(pid, maker):
                for a in (pid, maker):
                    if self.one("SELECT count(*) FROM friends WHERE pid = ? AND ended = 0 AND removed = 0", a)[0] >= FRIENDS_MAX:
                        raise FriendsError(409, "one of you already has %d friends here" % FRIENDS_MAX, "conflict")
                for a, o, bond in ((pid, maker, {"role": "taker", "mine": pub, "pub": mpub, "name": name, "mac": mmac, "keep": keep}),
                                   (maker, pid, {"role": "maker", "mine": mpub, "pub": pub, "name": self.name_of(pid), "mac": mac, "keep": mkeep})):
                    row = self.one("SELECT read, bonds FROM friends WHERE pid = ? AND other = ? AND removed = 0", a, o)
                    # connected again: the earlier bonds stay, what was written with them is still to be read
                    bonds = (json.loads(row[1]) if row else []) + [dict(bond, at=t)]
                    self.db.execute("INSERT OR REPLACE INTO friends (pid, other, since, read, bonds) VALUES (?, ?, ?, ?, ?)",
                                    (a, o, t, row[0] if row else 0, json.dumps(bonds[-BONDS_MAX:], ensure_ascii=False)))
                self.db.execute("DELETE FROM links WHERE id = ?", (lid,))
                self.bump(pid, maker)
            return {"id": maker, "name": name, "since": t}

    # -- another device of the same person --------------------------------------------------
    #
    # The new device (N) says how it will be known (`commit`) and what it is called; one that has the
    # secret (O) shows that, and once the person says it's theirs, answers with a public key and a nonce;
    # only then N shows its own. Both make the same three pictures of all that; the person taps them on O,
    # and O gives N the secret, locked. The host carries it, and is what the pictures are there to catch.

    def _adds(self, pid: str) -> list:
        t = time.time()
        for k in [k for k, v in self.adds.items() if t - v["made"] > ADD_S]:
            self.adds.pop(k)
        return sorted((v for v in self.adds.values() if v["pid"] == pid), key=lambda v: v["made"])

    def add_ask(self, pid: str, b: dict) -> dict:
        commit = shape(HEX32_RE, b.get("commit"), "commit")
        with self.tx():
            t = time.time()
            if not self.pub_of(pid):
                raise FriendsError(409, "there is nothing to add this device to yet", "conflict")
            mine = [x for x in self.added.get(pid, []) if t - x < 3600]
            if len(mine) >= ADDS_HOUR:
                raise FriendsError(429, "that's a lot of new devices: try again in an hour", "rate_limited")
            self.added[pid] = mine + [t]
            for v in self._adds(pid)[:-(ADDS_OPEN - 1) or None]:
                self.adds.pop(v["id"])                  # an older one: its device gave up
            aid = "a_" + secrets.token_hex(8)
            self.adds[aid] = {"id": aid, "pid": pid, "commit": commit, "label": label_of(b.get("label")), "state": "asked", "made": t}
            self.bump(pid)
            return {"id": aid, "expires": int((t + ADD_S) * 1000)}

    def _add(self, pid: str, aid: str) -> dict:
        v = next((v for v in self._adds(pid) if v["id"] == aid), None)
        if not v:
            raise FriendsError(404, "this took too long, or was cancelled: start again on the new device", "not_found")
        return v

    def add_get(self, pid: str, aid: str, state: str, wait: float) -> dict:
        """How far it is; waits while it is still `state`."""
        end = time.monotonic() + max(0.0, min(float(wait), WAIT_MAX))
        with self.news:
            while True:
                v, left = self._add(pid, aid), end - time.monotonic()
                if v["state"] != state or left <= 0 or self.waiting.get(pid, 0) >= WAITERS:
                    return {k: v[k] for k in ("id", "state", "label", "commit", "answer", "show", "box") if k in v}
                self.waiting[pid] = self.waiting.get(pid, 0) + 1
                try:
                    self.news.wait(min(left, 5))
                finally:
                    self.waiting[pid] -= 1

    def add_step(self, pid: str, aid: str, step: str, b: dict) -> dict:
        with self.tx():
            v = self._add(pid, aid)
            if step == "refuse":
                v["state"] = "refused"
            else:
                was, to = {"answer": ("asked", "answered"), "show": ("answered", "shown"), "give": ("shown", "given")}[step]
                if v["state"] != was:
                    raise FriendsError(409, "another of your devices did this already", "conflict")
                if step == "give":
                    v["box"] = base64.b64encode(unbox(b.get("box"), 4000, "box")).decode()
                else:
                    v[step] = {"pub": shape(HEX32_RE, b.get("pub"), "pub"), "nonce": shape(NONCE_RE, b.get("nonce"), "nonce")}
                v["state"] = to
            self.bump(pid)
            return {"state": v["state"]}

    # -- the list --------------------------------------------------------------------------

    def listing(self, pid: str) -> dict:
        self.sweep()
        with self.lock:
            rows = self.db.execute("SELECT other, since, read, ended, bonds FROM friends WHERE pid = ? AND removed = 0", (pid,)).fetchall()
            removed = [{"id": r[0], "at": r[1]} for r in self.db.execute(
                "SELECT other, removed FROM friends WHERE pid = ? AND removed > 0", (pid,))]
            rev = self.one("SELECT rev FROM people WHERE pid = ?", pid)[0]
            seq = self.one("SELECT max(seq) FROM msgs WHERE pid = ?", pid)[0] or 0
            out = []
            for other, since, read, ended, bonds in rows:
                last = self.one("SELECT at, mine FROM msgs WHERE pid = ? AND peer = ? AND gone = 0 ORDER BY at DESC, seq DESC LIMIT 1", pid, other)
                n = self.one("SELECT count(*) FROM msgs WHERE pid = ? AND peer = ? AND gone = 0 AND mine = 0 AND at > ?",
                             pid, other, read)[0]
                f = {"id": other, "name": self.name_of(other), "since": since, "read": read, "unread": n, "bonds": json.loads(bonds),
                     "last": {"at": last[0], "from": "me" if last[1] else "them"} if last else None}
                if ended or not self.alive(other):
                    f["gone"] = True
                out.append(f)
            me = {"id": pid, "name": self.name_of(pid), "pub": self.pub_of(pid)}
            blocked = [{"id": r[0], "name": self.name_of(r[0]), "at": r[1]} for r in self.db.execute(
                "SELECT other, at FROM blocks WHERE pid = ? ORDER BY at", (pid,))]
            adding = [{"id": v["id"], "label": v["label"], "state": v["state"], "at": int(v["made"] * 1000)}
                      for v in self._adds(pid) if v["state"] in ("asked", "answered", "shown")]
        out.sort(key=lambda f: -((f["last"] or {}).get("at") or f["since"]))
        return {"me": me, "friends": out, "removed": removed, "blocked": blocked, "reasons": list(REASONS), "adding": adding, "epoch": self.epoch, "rev": rev, "cursor": seq, "keep_days": KEEP_DAYS,
                "limits": {"text": TEXT_MAX, "files": FILES_MAX, "bytes": FILES_BYTES}}

    def remove(self, pid: str, other: str) -> None:
        """Ends it for both. Whoever does it loses their copies; the other keeps theirs, to read only."""
        with self.tx():
            if not PID_RE.match(str(other)) or not self.one(
                    "SELECT 1 FROM friends WHERE pid = ? AND other = ? AND removed = 0", pid, other):
                raise FriendsError(404, "you aren't connected with this person", "not_found")
            self.db.execute("UPDATE friends SET removed = ? WHERE pid = ? AND other = ?", (int(time.time() * 1000), pid, other))
            self.db.execute("UPDATE friends SET ended = 1 WHERE pid = ? AND other = ?", (other, pid))
            self.db.execute("DELETE FROM files WHERE pid = ? AND id IN (SELECT id FROM msgs WHERE pid = ? AND peer = ?)",
                            (pid, pid, other))
            self.db.execute("DELETE FROM msgs WHERE pid = ? AND peer = ?", (pid, other))
            self.bump(pid, other)

    def block(self, pid: str, other: str) -> None:
        """Ends it, if they are connected, and keeps it ended. Someone who isn't a friend any more can be blocked too."""
        with self.tx():
            if not PID_RE.match(str(other)) or other == pid or not self.one("SELECT 1 FROM friends WHERE pid = ? AND other = ?", pid, other):
                raise FriendsError(404, "you were never connected with this person", "not_found")
            self.db.execute("INSERT OR IGNORE INTO blocks VALUES (?, ?, ?)", (pid, other, int(time.time() * 1000)))
            self.bump(pid)
        try:
            self.remove(pid, other)
        except FriendsError:
            pass                        # removed before

    def unblock(self, pid: str, other: str) -> None:
        with self.tx():
            if not self.db.execute("DELETE FROM blocks WHERE pid = ? AND other = ?", (pid, str(other))).rowcount:
                raise FriendsError(404, "this person isn't blocked", "not_found")
            self.bump(pid)

    def report(self, pid: str, other: str, b: dict) -> dict:
        reason = b.get("reason")
        if reason not in REASONS:
            raise FriendsError(400, "reason is one of: " + ", ".join(REASONS))
        note = CTRL_RE.sub("", b.get("note") if isinstance(b.get("note"), str) else "").strip()[:2000]
        shown = []
        for m in (b.get("messages") if isinstance(b.get("messages"), list) else [])[:SHOWN_MAX]:
            if isinstance(m, dict) and isinstance(m.get("text"), str):
                at = m.get("at")
                shown.append({"at": int(at) if isinstance(at, (int, float)) and not isinstance(at, bool) else 0,
                              "from": "me" if m.get("from") == "me" else "them",
                              "text": CTRL_RE.sub("", m["text"])[:SHOWN_TEXT],
                              "files": m["files"] if isinstance(m.get("files"), int) and 0 <= m["files"] <= FILES_MAX else 0})
        t = int(time.time() * 1000)
        with self.tx():
            if not PID_RE.match(str(other)) or not self.one("SELECT 1 FROM friends WHERE pid = ? AND other = ?", pid, other):
                raise FriendsError(404, "you were never connected with this person", "not_found")
            if self.one("SELECT count(*) FROM reports WHERE pid = ? AND at > ?", pid, t - 86400_000)[0] >= REPORTS_DAY:
                raise FriendsError(429, "that's a lot of reports for one day: try again tomorrow", "rate_limited")
            rid = "r_" + secrets.token_hex(8)
            self.db.execute("INSERT INTO reports VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (rid, pid, other, self.name_of(pid), self.name_of(other), t, reason, note, json.dumps(shown, ensure_ascii=False)))
        return {"id": rid, "reported": True}

    def reports(self) -> list:
        """For the host's owner. The newest first."""
        self.sweep()
        with self.lock:
            return [{"id": r[0], "by": r[1], "about": r[2], "at": r[3], "reason": r[4], "note": r[5], "messages": json.loads(r[6])}
                    for r in self.db.execute("SELECT id, name, about, at, reason, note, shown FROM reports ORDER BY at DESC")]

    def report_done(self, rid: str) -> None:
        with self.tx():
            if not self.db.execute("DELETE FROM reports WHERE id = ?", (str(rid),)).rowcount:
                raise FriendsError(404, "no such report", "not_found")

    def forget(self, hashes) -> int:
        """This person's key was deleted for good. What their friends have stays with them, to read only."""
        n = 0
        for h in [str(x) for x in hashes if x]:
            with self.tx():
                row = self.one("SELECT pid FROM people WHERE hash = ?", h)
                if not row:
                    continue
                pid, n = row[0], n + 1
                others = [r[0] for r in self.db.execute("SELECT other FROM friends WHERE pid = ?", (pid,))]
                self.db.execute("UPDATE friends SET ended = 1 WHERE other = ?", (pid,))
                for sql in ("DELETE FROM friends WHERE pid = ?", "DELETE FROM msgs WHERE pid = ?", "DELETE FROM files WHERE pid = ?",
                            "DELETE FROM links WHERE pid = ?", "DELETE FROM blocks WHERE pid = ?", "DELETE FROM reports WHERE pid = ?"):
                    self.db.execute(sql, (pid,))
                # the id stays, for the friends who still have messages from it: no key, and no public key
                self.db.execute("UPDATE people SET hash = ?, pub = NULL WHERE pid = ?", ("gone:" + pid, pid))
                if not self.one("SELECT 1 FROM friends WHERE other = ? AND removed = 0", pid):
                    self.db.execute("DELETE FROM people WHERE pid = ?", (pid,))
                self.adds = {k: v for k, v in self.adds.items() if v["pid"] != pid}
                self.sent.pop(pid, None)
                self.added.pop(pid, None)
                self.bump(*others)
        return n

    def read(self, pid: str, other: str, at) -> dict:
        if isinstance(at, bool) or not isinstance(at, (int, float)):
            raise FriendsError(400, "at is a time in milliseconds")
        at = min(int(at), int(time.time() * 1000) + 1000)
        with self.tx():
            if not self.one("SELECT 1 FROM friends WHERE pid = ? AND other = ? AND removed = 0", pid, str(other)):
                raise FriendsError(404, "you aren't connected with this person", "not_found")
            if self.db.execute("UPDATE friends SET read = ? WHERE pid = ? AND other = ? AND read < ?",
                               (at, pid, other, at)).rowcount:
                self.bump(pid)
            return {"read": self.one("SELECT read FROM friends WHERE pid = ? AND other = ?", pid, other)[0]}

    # -- messages ---------------------------------------------------------------------------

    def send(self, pid: str, other: str, b: dict) -> dict:
        cid = b.get("id")
        if not isinstance(cid, str) or not ID_RE.match(cid):
            raise FriendsError(400, "id: 8 to 64 letters, digits, - or _ (the same when you send it again)")
        # the sender is part of it: a friend's id can never meet one of someone else's messages
        mid = "m_" + sha(pid + "/" + cid)[:32]
        bond = shape(BOND_RE, b.get("bond"), "bond")
        body = unbox(b.get("box"), BOX_MAX, "the message")
        files = b.get("files") or []
        if not isinstance(files, list) or len(files) > FILES_MAX:
            raise FriendsError(400, "up to %d files fit in one message" % FILES_MAX)
        files = [unbox(x, FILES_BYTES + 28, "a file") for x in files]
        size = len(body) + sum(len(d) for d in files)
        if size - len(body) > FILES_BYTES + 28 * FILES_MAX:
            raise FriendsError(413, "the files are too big for one message (%d MB fit)" % (FILES_BYTES >> 20), "payload_too_large")
        t = time.time()
        with self.lock:
            self.need_friend(pid, other)
            had = self.one("SELECT seq, at FROM msgs WHERE pid = ? AND id = ?", pid, mid)
            if had:
                return {"id": mid, "seq": had[0], "at": had[1], "again": True}
            if not self.alive(other):
                raise FriendsError(410, "%s doesn't have a key on this host any more" % self.name_of(other), "gone")
            mine = [x for x in self.sent.get(pid, []) if t - x < RATE_S]
            if len(mine) >= RATE:
                raise FriendsError(429, "that's a lot of messages: try again in a few minutes", "rate_limited")
            self.sent[pid] = mine + [t]
        self.sweep()
        with self.tx():
            self.need_friend(pid, other)
            had = self.one("SELECT seq, at FROM msgs WHERE pid = ? AND id = ?", pid, mid)
            if had:
                return {"id": mid, "seq": had[0], "at": had[1], "again": True}
            if bond != bond_id(self.pub_of(pid) or "", self.pub_of(other) or ""):
                raise FriendsError(409, "you were connected anew meanwhile: send it again", "bond_changed")
            for p, who in ((pid, "Your"), (other, "Their")):
                if (self.one("SELECT sum(size) FROM msgs WHERE pid = ?", p)[0] or 0) + size > MAILBOX_BYTES:
                    raise FriendsError(507, "%s mailbox on the host is full: it empties as messages turn %d days old"
                                       % (who, KEEP_DAYS), "mailbox_full")
            if (self.one("SELECT sum(size) FROM msgs WHERE pid = ? AND peer = ? AND mine = 0", other, pid)[0] or 0) + size > PAIR_BYTES:
                raise FriendsError(507, "you sent %s a lot in the last %d days: the host has no more room for it" % (self.name_of(other), KEEP_DAYS),
                                   "mailbox_full")
            last = self.one("SELECT max(at) FROM msgs WHERE (pid = ? AND peer = ?) OR (pid = ? AND peer = ?)",
                            pid, other, other, pid)[0] or 0
            at = max(int(t * 1000), last + 1)
            seq = 0
            for p, q, own in ((other, pid, 0), (pid, other, 1)):
                seq = self.next()
                self.db.execute("INSERT INTO msgs (seq, id, pid, peer, mine, at, size, bond, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (seq, mid, p, q, own, at, size, bond, body))
                self.db.executemany("INSERT INTO files VALUES (?, ?, ?, ?)", [(p, mid, n, d) for n, d in enumerate(files)])
            return {"id": mid, "seq": seq, "at": at}

    def news_for(self, pid: str, after: int, rev, wait: float) -> dict:
        """Everything of mine after `after`, oldest first; waits for the first thing up to `wait` seconds.
        `rev`: the list of friends the device has; a newer one is an answer too."""
        end = time.monotonic() + max(0.0, min(float(wait), WAIT_MAX))
        self.sweep()
        with self.news:
            if self.waiting.get(pid, 0) >= WAITERS:
                end = 0.0
            while True:
                rows = self.db.execute("SELECT seq, id, peer, mine, at, gone, bond, body FROM msgs WHERE pid = ? AND seq > ? "
                                       "ORDER BY seq LIMIT ?", (pid, after, BATCH + 1)).fetchall()
                got = self.one("SELECT rev FROM people WHERE pid = ?", pid)
                now_rev = got[0] if got else 0
                left = end - time.monotonic()
                if rows or (rev is not None and now_rev != rev) or left <= 0:
                    break
                self.waiting[pid] = self.waiting.get(pid, 0) + 1
                try:
                    self.news.wait(left)
                finally:
                    self.waiting[pid] -= 1
            sizes: dict = {}
            for mid, n in [] if not rows else self.db.execute("SELECT files.id, length(files.body) FROM files JOIN msgs ON msgs.pid = files.pid "
                    "AND msgs.id = files.id WHERE msgs.pid = ? AND msgs.seq > ? AND msgs.seq <= ? ORDER BY files.id, files.n", (pid, after, rows[-1][0])):
                sizes.setdefault(mid, []).append(n)
        out, size, cursor = [], 0, after
        for seq, mid, peer, mine, at, gone, bond, body in rows[:BATCH]:
            if out and size + len(body or b"") > BATCH_BYTES:
                break
            size += len(body or b"")
            cursor = seq
            m = {"id": mid, "seq": seq, "peer": peer, "from": "me" if mine else "them", "at": at}
            if gone:
                m["gone"] = True
            else:
                m.update(bond=bond, box=base64.b64encode(body).decode(), files=sizes.get(mid, []))
            out.append(m)
        return {"messages": out, "cursor": cursor, "epoch": self.epoch, "rev": now_rev, "more": bool(rows) and rows[-1][0] > cursor}

    def file(self, pid: str, mid: str, n: str) -> bytes:
        """One file of a message, locked as it came."""
        k = int(n) if re.match(r"^[0-9]{1,3}$", str(n)) else -1
        with self.lock:
            f = self.one("SELECT body FROM files WHERE pid = ? AND id = ? AND n = ?", pid, mid, k)
        if not f:
            raise FriendsError(404, "the host doesn't have this file any more (it keeps them %d days)" % KEEP_DAYS, "not_found")
        return f[0]

    def delete(self, pid: str, mid: str) -> dict:
        """My copy only. A mark stays for KEEP_DAYS, so my other devices and my home base delete theirs."""
        if not re.match(r"^m_[0-9a-f]{32}$", str(mid)):
            raise FriendsError(404, "no such message", "not_found")
        with self.tx():
            row = self.one("SELECT peer FROM msgs WHERE pid = ? AND id = ?", pid, mid)
            self.db.execute("DELETE FROM files WHERE pid = ? AND id = ?", (pid, mid))
            seq = self.next()
            if row:
                self.db.execute("UPDATE msgs SET gone = 1, seq = ?, body = NULL, size = 0 WHERE pid = ? AND id = ?",
                                (seq, pid, mid))
            else:                       # older than the host keeps: still on my other devices
                n = self.one("SELECT count(*) FROM msgs WHERE pid = ? AND gone = 1", pid)[0]
                if n < 5000:
                    self.db.execute("INSERT INTO msgs (seq, id, pid, peer, mine, at, gone) VALUES (?, ?, ?, '', 0, ?, 1)",
                                    (seq, mid, pid, int(time.time() * 1000)))
            self.bump(pid)
        return {"deleted": True}

    # -- keeping house ------------------------------------------------------------------------

    def sweep(self, force: bool = False) -> int:
        t = time.time()
        if not force and t - self.swept < 3600:
            return 0
        self.swept = t
        old = int((t - KEEP_DAYS * 86400) * 1000)
        with self.tx():
            self.db.execute("DELETE FROM files WHERE EXISTS (SELECT 1 FROM msgs WHERE msgs.pid = files.pid "
                            "AND msgs.id = files.id AND msgs.at < ?)", (old,))
            n = self.db.execute("DELETE FROM msgs WHERE at < ?", (old,)).rowcount
            self.db.execute("DELETE FROM links WHERE exp < ?", (t,))
            self.db.execute("DELETE FROM reports WHERE at < ?", (int((t - REPORT_DAYS * 86400) * 1000),))
            for pid in [p for p, ts in self.sent.items() if not ts or t - ts[-1] > RATE_S]:
                self.sent.pop(pid, None)
        return n

    def rekey(self, old_key: str, new_key: str, commit=None) -> int:
        """A key is being replaced (local_ai_keys.Keys.replace): it is the same person, and their messages
        never depended on it. Then commit() (which saves the new key): both or neither."""
        with self.tx():
            n = self.db.execute("UPDATE people SET hash = ? WHERE hash = ?", (sha(new_key), sha(old_key))).rowcount
            if commit:
                commit()
        return n


class _Tx:
    def __init__(self, f: Friends):
        self.f = f

    def __enter__(self):
        self.f.lock.acquire()
        try:
            self.f.db.execute("BEGIN IMMEDIATE")
        except BaseException:
            self.f.lock.release()
            raise

    def __exit__(self, kind, *_):
        try:
            self.f.db.execute("ROLLBACK" if kind else "COMMIT")
            if not kind:
                self.f.news.notify_all()
        finally:
            self.f.lock.release()


# -- HTTP (the router's /v1/friends...) -------------------------------------------------------

def route(f: Friends, method: str, parts: list, query: dict, name: str, raw_key: str, body) -> tuple:
    """parts: the path after /v1/friends. body(): the JSON object sent. Returns (status, object) or
    (200, bytes, headers)."""
    def q(k, d):
        return query.get(k, [d])[0]
    pid = f.person(name, raw_key)
    if method == "GET":
        if not parts:
            return 200, f.listing(pid)
        if parts == ["links"]:
            return 200, {"links": f.links(pid)}
        if parts == ["messages"]:
            try:
                after, wait = int(q("after", "0")), float(q("wait", "0"))
                rev = int(q("rev", "-1"))
            except ValueError:
                raise FriendsError(400, "after, rev and wait are numbers") from None
            if not (0 <= after < 2 ** 62 and wait == wait):
                raise FriendsError(400, "after, rev and wait are numbers")
            return 200, f.news_for(pid, after, rev if rev >= 0 else None, wait)
        if len(parts) == 3 and parts[0] == "files":
            return 200, f.file(pid, parts[1], parts[2]), {"Content-Type": "application/octet-stream", "Content-Disposition": "attachment",
                                                          "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store"}
        if len(parts) == 2 and parts[0] == "devices":
            try:
                wait = float(q("wait", "0"))
            except ValueError:
                wait = 0.0
            return 200, f.add_get(pid, parts[1], q("state", ""), wait if wait == wait else 0.0)
    elif method == "POST":
        if parts == ["me"]:
            b = body()
            return 200, f.set_pub(pid, b.get("pub"), b.get("start_over"))
        if parts == ["links"]:
            return 201, f.link_make(pid, body())
        if parts == ["links", "look"]:
            return 200, f.link_look(pid, body().get("look"))
        if parts == ["links", "accept"]:
            return 200, f.link_accept(pid, body())
        if parts == ["devices"]:
            return 201, f.add_ask(pid, body())
        if len(parts) == 3 and parts[0] == "devices" and parts[2] in ("answer", "show", "give", "refuse"):
            return 200, f.add_step(pid, parts[1], parts[2], body())
        if len(parts) == 2 and parts[1] == "messages":
            return 201, f.send(pid, parts[0], body())
        if len(parts) == 2 and parts[1] == "read":
            return 200, f.read(pid, parts[0], body().get("at"))
        if len(parts) == 2 and parts[1] == "block":
            f.block(pid, parts[0])
            return 200, {"blocked": True}
        if len(parts) == 2 and parts[1] == "report":
            return 201, f.report(pid, parts[0], body())
    elif method == "DELETE":
        if len(parts) == 2 and parts[0] == "links":
            f.link_cancel(pid, parts[1])
            return 200, {"cancelled": True}
        if len(parts) == 2 and parts[0] == "messages":
            return 200, f.delete(pid, parts[1])
        if len(parts) == 2 and parts[1] == "block":
            f.unblock(pid, parts[0])
            return 200, {"unblocked": True}
        if len(parts) == 1:
            f.remove(pid, parts[0])
            return 200, {"removed": True}
    raise FriendsError(404, "unknown path", "not_found")
