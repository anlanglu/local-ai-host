"""Messages between friends: people with a key on this host write to each other.

The host is the only thing everyone shares, so messages pass through it, and only pass: each one is
stored twice, one copy sealed to each person's key (local_ai_vault: X25519 + AES-256-GCM), and is
deleted KEEP_DAYS after it was sent. The lasting copy is on each person's home base, or in their
browser or app without one. No agent, model, memory or schedule here ever reads one.

People connect with a private friend link: one of them makes a code (one use, LINK_DAYS), sends it
any way they like, and the other opens it. There is no list of who has a key, and no search. The
host keeps only the code's hash.

A person is a key's entry in router-keys.json under an id of its own ("f_..."), which follows a
replaced key (the entry's "replaced" hashes say it is the same person; rekey() seals the messages
to the new key) and a renamed one (the same hash). A new key that gets an old name is a new person.

What stays in the clear in ~/.local_ai/friends.db (0600): who is connected with whom, and each
message's time, size and direction. Never logged: any of that, or a text.

Every change that concerns someone gets the next number of one counter: `seq` for a message (or a
deletion), `rev` for their list of friends. A device asks for everything after the last number it
saw and is answered at once when there is something, else after `wait` seconds. `epoch` names the file:
when it differs from the one a device saw, the numbers started over.

Ending a friendship: whoever does it is `removed` from it (their copies go, here at once and on their
devices and home base when those see it in the list), for the other it has `ended`: they can still read
what they have, and remove it too.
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

import local_ai_vault as vault

KEEP_DAYS = 30
LINK_DAYS = 7
LINKS_MAX = 10                          # open links per person
FRIENDS_MAX = 100
TEXT_MAX = 20_000                       # characters a person writes
SHARED_MAX = 10                         # parts copied out of a chat, per message
SHARED_CHARS = 400_000                  # all of them together
FILES_MAX = 12
FILES_BYTES = 11 * 1024 * 1024          # one message's files (the router takes 16 MB of JSON)
MAILBOX_BYTES = 1024 ** 3               # one person's copies, everything of 30 days
PAIR_BYTES = 400 * 1024 ** 2            # of those, what one friend may have put there
RATE, RATE_S = 60, 600                  # messages one person may send, in this many seconds
WAIT_MAX = 25
WAITERS = 16                            # of one person's devices waiting at once; more are answered at once
BATCH, BATCH_BYTES = 100, 4 * 1024 * 1024   # one answer to "what is new"
CODE_RE = re.compile(r"^mtf_[A-Za-z0-9_-]{32}$")
ID_RE = re.compile(r"^[A-Za-z0-9_-]{8,64}$")
PID_RE = re.compile(r"^f_[0-9a-f]{16}$")
MIME_RE = re.compile(r"^[a-z0-9][a-z0-9.+-]{0,60}/[a-z0-9][a-z0-9.+-]{0,80}$")
PICTURES = ("image/png", "image/jpeg", "image/webp", "image/gif")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
BIDI_RE = re.compile("[‎‏‪-‮⁦-⁩]")

SCHEMA = """
CREATE TABLE IF NOT EXISTS people (pid TEXT PRIMARY KEY, name TEXT, hash TEXT, pub TEXT, rev INTEGER DEFAULT 0);
CREATE UNIQUE INDEX IF NOT EXISTS people_hash ON people (hash);
CREATE TABLE IF NOT EXISTS links (id TEXT PRIMARY KEY, code TEXT UNIQUE, pid TEXT, made REAL, exp REAL);
CREATE TABLE IF NOT EXISTS friends (pid TEXT, other TEXT, since INTEGER, read INTEGER DEFAULT 0,
                                    ended INTEGER DEFAULT 0, removed INTEGER DEFAULT 0, PRIMARY KEY (pid, other));
CREATE TABLE IF NOT EXISTS msgs (seq INTEGER, id TEXT, pid TEXT, peer TEXT, mine INTEGER, at INTEGER,
                                 gone INTEGER DEFAULT 0, size INTEGER DEFAULT 0, body BLOB, PRIMARY KEY (pid, id));
CREATE INDEX IF NOT EXISTS msgs_seq ON msgs (pid, seq);
CREATE INDEX IF NOT EXISTS msgs_peer ON msgs (pid, peer, at);
CREATE TABLE IF NOT EXISTS files (pid TEXT, id TEXT, n INTEGER, body BLOB, PRIMARY KEY (pid, id, n));
CREATE TABLE IF NOT EXISTS counter (n INTEGER, epoch TEXT);
"""


class FriendsError(Exception):
    def __init__(self, status: int, message: str, kind: str = "invalid_request_error"):
        super().__init__(message)
        self.status, self.message, self.kind = status, message, kind


def sha(s: str) -> str:
    return hashlib.sha256(s.encode()).hexdigest()


def clean(s, limit: int, what: str) -> str:
    if s is None:
        return ""
    if not isinstance(s, str):
        raise FriendsError(400, "%s is text" % what)
    s = CTRL_RE.sub("", s.replace("\r\n", "\n"))
    if len(s) > limit:
        raise FriendsError(413, "%s is too long (%d characters; %d fit)" % (what, len(s), limit), "payload_too_large")
    return s


def clean_file_name(s) -> str:
    s = BIDI_RE.sub("", CTRL_RE.sub("", str(s or ""))).replace("/", "_").replace("\\", "_").strip()
    return s[:120] or "file"


class Friends:
    def __init__(self, path: Path, entries):
        """entries() -> {key name: its router-keys.json entry} (KeyStore.names)."""
        if not vault.AVAILABLE:
            raise FriendsError(503, "messages need the cryptography package on the host", "unavailable")
        self.entries = entries
        self.lock = threading.RLock()
        self.news = threading.Condition(self.lock)
        self.waiting: dict = {}         # pid -> devices waiting for news right now (WAITERS)
        self.sent: dict = {}            # pid -> times of its last messages (RATE)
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
        pub = vault.pub_for(raw_key)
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
                    # replaced where rekey() did not run: the same person; what was sealed to the old key is lost
                    self.db.execute("UPDATE people SET hash = ?, pub = ? WHERE pid = ?", (h, pub, pid))
                    return pid
            pid = "f_" + secrets.token_hex(8)
            self.db.execute("INSERT INTO people (pid, name, hash, pub) VALUES (?, ?, ?, ?)", (pid, name, h, pub))
            return pid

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

    def link_make(self, pid: str) -> dict:
        t = time.time()
        code = "mtf_" + secrets.token_urlsafe(24)
        with self.tx():
            self.db.execute("DELETE FROM links WHERE exp < ?", (t,))
            if self.one("SELECT count(*) FROM links WHERE pid = ?", pid)[0] >= LINKS_MAX:
                raise FriendsError(429, "you have %d unused friend links: cancel one first" % LINKS_MAX, "rate_limited")
            lid = "l_" + secrets.token_hex(8)
            self.db.execute("INSERT INTO links VALUES (?, ?, ?, ?, ?)", (lid, sha(code), pid, t, t + LINK_DAYS * 86400))
        return {"id": lid, "code": code, "expires": int((t + LINK_DAYS * 86400) * 1000)}

    def links(self, pid: str) -> list:
        with self.lock:
            return [{"id": r[0], "made": int(r[1] * 1000), "expires": int(r[2] * 1000)} for r in self.db.execute(
                "SELECT id, made, exp FROM links WHERE pid = ? AND exp > ? ORDER BY made", (pid, time.time()))]

    def link_cancel(self, pid: str, lid: str) -> None:
        with self.tx():
            if not self.db.execute("DELETE FROM links WHERE pid = ? AND id = ?", (pid, lid)).rowcount:
                raise FriendsError(404, "no such link (it may have been used)", "not_found")

    def _link(self, code) -> tuple:
        row = None
        if isinstance(code, str) and CODE_RE.match(code):
            row = self.one("SELECT id, pid FROM links WHERE code = ? AND exp > ?", sha(code), time.time())
        if not row or not self.alive(row[1]):
            raise FriendsError(404, "this friend link was used already, cancelled or has expired: ask for a new one",
                               "not_found")
        return row

    def _friends(self, pid: str, other: str) -> bool:
        return bool(self.one("SELECT 1 FROM friends WHERE pid = ? AND other = ? AND ended = 0 AND removed = 0", pid, other))

    def link_look(self, pid: str, code) -> dict:
        with self.lock:
            _, maker = self._link(code)
            return {"name": self.name_of(maker), "you": maker == pid,
                    "friend": maker if self._friends(pid, maker) else None}

    def link_accept(self, pid: str, code) -> dict:
        t = int(time.time() * 1000)
        with self.tx():
            lid, maker = self._link(code)
            if maker == pid:
                raise FriendsError(400, "this is your own friend link: send it to someone else")
            if not self._friends(pid, maker):
                for a in (pid, maker):
                    if self.one("SELECT count(*) FROM friends WHERE pid = ? AND ended = 0 AND removed = 0", a)[0] >= FRIENDS_MAX:
                        raise FriendsError(409, "one of you already has %d friends here" % FRIENDS_MAX, "conflict")
                for a, b in ((pid, maker), (maker, pid)):
                    self.db.execute("INSERT OR REPLACE INTO friends (pid, other, since, read) VALUES (?, ?, ?, 0)", (a, b, t))
                self.db.execute("DELETE FROM links WHERE id = ?", (lid,))
                self.bump(pid, maker)
            return {"id": maker, "name": self.name_of(maker), "since": t}

    # -- the list --------------------------------------------------------------------------

    def _open(self, raw_key: str, pid: str, mid: str, body) -> dict | None:
        try:
            return json.loads(vault.open_blob(raw_key, body, f"friend/{pid}/{mid}".encode()))
        except (vault.Denied, ValueError):
            return None                 # sealed to a key that was replaced elsewhere

    def listing(self, pid: str, raw_key: str) -> dict:
        self.sweep()
        with self.lock:
            rows = self.db.execute("SELECT other, since, read, ended FROM friends WHERE pid = ? AND removed = 0", (pid,)).fetchall()
            removed = [{"id": r[0], "at": r[1]} for r in self.db.execute(
                "SELECT other, removed FROM friends WHERE pid = ? AND removed > 0", (pid,))]
            rev = self.one("SELECT rev FROM people WHERE pid = ?", pid)[0]
            seq = self.one("SELECT max(seq) FROM msgs WHERE pid = ?", pid)[0] or 0
            got = []
            for other, since, read, ended in rows:
                last = self.one("SELECT id, mine, at, body FROM msgs WHERE pid = ? AND peer = ? AND gone = 0 "
                                "ORDER BY at DESC, seq DESC LIMIT 1", pid, other)
                n = self.one("SELECT count(*) FROM msgs WHERE pid = ? AND peer = ? AND gone = 0 AND mine = 0 AND at > ?",
                             pid, other, read)[0]
                got.append((other, self.name_of(other), since, read, n, last, not ended and self.alive(other)))
            me = self.name_of(pid)
        out = []
        for other, name, since, read, n, last, alive in got:
            f = {"id": other, "name": name, "since": since, "read": read, "unread": n, "last": None}
            if not alive:
                f["gone"] = True
            if last:
                m = self._open(raw_key, pid, last[0], last[3]) or {}
                f["last"] = {"at": last[2], "from": "me" if last[1] else "them", "text": preview(m),
                             "files": len(m.get("files") or []), "shared": bool(m.get("shared"))}
            out.append(f)
        out.sort(key=lambda f: -((f["last"] or {}).get("at") or f["since"]))
        return {"me": {"id": pid, "name": me}, "friends": out, "removed": removed, "epoch": self.epoch, "rev": rev, "cursor": seq, "keep_days": KEEP_DAYS,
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
        text = clean(b.get("text"), TEXT_MAX, "the message")
        shared = self._shared(b.get("shared"))
        files, datas = self._files(b.get("files"), len(shared))
        if not text.strip() and not shared and not files:
            raise FriendsError(400, "there is nothing in this message")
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
            pubs = {p: self.one("SELECT pub FROM people WHERE pid = ?", p)[0] for p in (pid, other)}
        self.sweep()
        body = json.dumps({"text": text, "shared": shared, "files": files}, ensure_ascii=False).encode()
        sealed = {p: (vault.seal(pubs[p], body, f"friend/{p}/{mid}".encode()),
                      [vault.seal(pubs[p], d, f"friend/{p}/{mid}/{n}".encode()) for n, d in enumerate(datas)])
                  for p in (pid, other)}
        size = len(body) + sum(len(d) for d in datas)
        with self.tx():
            self.need_friend(pid, other)
            had = self.one("SELECT seq, at FROM msgs WHERE pid = ? AND id = ?", pid, mid)
            if had:
                return {"id": mid, "seq": had[0], "at": had[1], "again": True}
            for p, who in ((pid, "Your"), (other, "Their")):
                if (self.one("SELECT sum(size) FROM msgs WHERE pid = ?", p)[0] or 0) + size > MAILBOX_BYTES:
                    raise FriendsError(507, "%s mailbox on the host is full: it empties as messages turn %d days old"
                                       % (who, KEEP_DAYS), "mailbox_full")
                if self.one("SELECT pub FROM people WHERE pid = ?", p)[0] != pubs[p]:
                    raise FriendsError(409, "a key was just replaced: send it again", "conflict")
            if (self.one("SELECT sum(size) FROM msgs WHERE pid = ? AND peer = ? AND mine = 0", other, pid)[0] or 0) + size > PAIR_BYTES:
                raise FriendsError(507, "you sent %s a lot in the last %d days: the host has no more room for it" % (self.name_of(other), KEEP_DAYS),
                                   "mailbox_full")
            last = self.one("SELECT max(at) FROM msgs WHERE (pid = ? AND peer = ?) OR (pid = ? AND peer = ?)",
                            pid, other, other, pid)[0] or 0
            at = max(int(t * 1000), last + 1)
            seq = 0
            for p, q, own in ((other, pid, 0), (pid, other, 1)):
                seq = self.next()
                body_, files_ = sealed[p]
                self.db.execute("INSERT INTO msgs (seq, id, pid, peer, mine, at, size, body) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                                (seq, mid, p, q, own, at, size, body_))
                self.db.executemany("INSERT INTO files VALUES (?, ?, ?, ?)", [(p, mid, n, d) for n, d in enumerate(files_)])
            return {"id": mid, "seq": seq, "at": at}

    def _shared(self, v) -> list:
        if v in (None, []):
            return []
        if not isinstance(v, list) or len(v) > SHARED_MAX or not all(isinstance(x, dict) for x in v):
            raise FriendsError(400, "shared: a list of up to %d parts of a chat" % SHARED_MAX)
        out, left = [], SHARED_CHARS
        for x in v:
            if x.get("role") not in ("user", "assistant"):
                raise FriendsError(400, "shared: each part's role is user or assistant")
            c = clean(x.get("content"), left, "what you share")
            left -= len(c)
            p = {"role": x["role"], "content": c}
            if isinstance(x.get("at"), (int, float)) and not isinstance(x.get("at"), bool) and 0 < x["at"] < 1e14:
                p["at"] = int(x["at"])
            if x.get("model"):
                p["model"] = clean(x["model"], 100, "the model's name")
            out.append(p)
        return out

    def _files(self, v, parts: int) -> tuple:
        if v in (None, []):
            return [], []
        if not isinstance(v, list) or len(v) > FILES_MAX or not all(isinstance(x, dict) for x in v):
            raise FriendsError(400, "up to %d files fit in one message" % FILES_MAX)
        metas, datas, total = [], [], 0
        for x in v:
            try:
                d = base64.b64decode(str(x.get("data") or "").encode(), validate=True)
            except (binascii.Error, ValueError):
                raise FriendsError(400, "a file's data is not base64") from None
            total += len(d)
            if not d:
                raise FriendsError(400, "a file is empty")
            if total > FILES_BYTES:
                raise FriendsError(413, "the files are too big for one message (%d MB fit)" % (FILES_BYTES >> 20),
                                   "payload_too_large")
            mime = str(x.get("mime") or "").lower()
            m = {"name": clean_file_name(x.get("name")), "mime": mime if MIME_RE.match(mime) else "application/octet-stream",
                 "size": len(d)}
            of = x.get("of")
            if isinstance(of, int) and not isinstance(of, bool) and 0 <= of < parts:
                m["of"] = of
            metas.append(m)
            datas.append(d)
        return metas, datas

    def news_for(self, pid: str, raw_key: str, after: int, rev, wait: float) -> dict:
        """Everything of mine after `after`, oldest first; waits for the first thing up to `wait` seconds.
        `rev`: the list of friends the device has; a newer one is an answer too."""
        end = time.monotonic() + max(0.0, min(float(wait), WAIT_MAX))
        self.sweep()
        with self.news:
            if self.waiting.get(pid, 0) >= WAITERS:
                end = 0.0
            while True:
                rows = self.db.execute("SELECT seq, id, peer, mine, at, gone, body FROM msgs WHERE pid = ? AND seq > ? "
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
        out, size, cursor = [], 0, after
        for seq, mid, peer, mine, at, gone, body in rows[:BATCH]:
            if out and size + len(body or b"") > BATCH_BYTES:
                break
            size += len(body or b"")
            cursor = seq
            m = {"id": mid, "seq": seq, "peer": peer, "from": "me" if mine else "them", "at": at}
            if gone:
                m["gone"] = True
            else:
                got = self._open(raw_key, pid, mid, body)
                if got is None:
                    continue
                m.update(got)
            out.append(m)
        return {"messages": out, "cursor": cursor, "epoch": self.epoch, "rev": now_rev, "more": bool(rows) and rows[-1][0] > cursor}

    def file(self, pid: str, raw_key: str, mid: str, n: str) -> tuple:
        k = int(n) if re.match(r"^[0-9]{1,3}$", str(n)) else -1
        with self.lock:
            m = self.one("SELECT body FROM msgs WHERE pid = ? AND id = ? AND gone = 0", pid, mid)
            f = self.one("SELECT body FROM files WHERE pid = ? AND id = ? AND n = ?", pid, mid, k)
        got = self._open(raw_key, pid, mid, m[0]) if m and f else None
        if not got:
            raise FriendsError(404, "the host doesn't have this file any more (it keeps them %d days)" % KEEP_DAYS, "not_found")
        try:
            return got["files"][k], vault.open_blob(raw_key, f[0], f"friend/{pid}/{mid}/{k}".encode())
        except (vault.Denied, IndexError):
            raise FriendsError(404, "this file can't be opened", "not_found") from None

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
            for pid in [p for p, ts in self.sent.items() if not ts or t - ts[-1] > RATE_S]:
                self.sent.pop(pid, None)
        return n

    def rekey(self, old_key: str, new_key: str, commit=None) -> int:
        """A key is being replaced (local_ai_keys.Keys.replace): seal its owner's messages to the new
        one, then commit() (which saves the new key). Both or neither."""
        n = 0
        with self.tx():
            row = self.one("SELECT pid FROM people WHERE hash = ?", sha(old_key))
            if row:
                pid, pub = row[0], vault.pub_for(new_key)
                for mid, body in self.db.execute("SELECT id, body FROM msgs WHERE pid = ? AND gone = 0", (pid,)).fetchall():
                    aad = f"friend/{pid}/{mid}".encode()
                    try:
                        self.db.execute("UPDATE msgs SET body = ? WHERE pid = ? AND id = ?",
                                        (vault.seal(pub, vault.open_blob(old_key, body, aad), aad), pid, mid))
                        n += 1
                    except vault.Denied:
                        pass            # already lost: it was sealed to an even older key
                for mid, k in self.db.execute("SELECT id, n FROM files WHERE pid = ?", (pid,)).fetchall():
                    aad = f"friend/{pid}/{mid}/{k}".encode()
                    body = self.one("SELECT body FROM files WHERE pid = ? AND id = ? AND n = ?", pid, mid, k)[0]
                    try:
                        self.db.execute("UPDATE files SET body = ? WHERE pid = ? AND id = ? AND n = ?",
                                        (vault.seal(pub, vault.open_blob(old_key, body, aad), aad), pid, mid, k))
                    except vault.Denied:
                        pass
                self.db.execute("UPDATE people SET hash = ?, pub = ? WHERE pid = ?", (sha(new_key), pub, pid))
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


def preview(m: dict) -> str:
    """One line for the list of friends."""
    t = m.get("text") or ""
    if not t.strip() and m.get("shared"):
        t = next((p["content"] for p in reversed(m["shared"]) if p.get("content", "").strip()), "")
    t = re.sub(r"[*_`#>|]+", "", t)
    return re.sub(r"\s+", " ", t).strip()[:140]


# -- HTTP (the router's /v1/friends...) -------------------------------------------------------

def route(f: Friends, method: str, parts: list, query: dict, name: str, raw_key: str, body) -> tuple:
    """parts: the path after /v1/friends. body(): the JSON object sent. Returns (status, object) or
    (200, bytes, headers)."""
    def q(k, d):
        return query.get(k, [d])[0]
    pid = f.person(name, raw_key)
    if method == "GET":
        if not parts:
            return 200, f.listing(pid, raw_key)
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
            return 200, f.news_for(pid, raw_key, after, rev if rev >= 0 else None, wait)
        if len(parts) == 3 and parts[0] == "files":
            meta, data = f.file(pid, raw_key, parts[1], parts[2])
            pic = meta["mime"] in PICTURES
            return 200, data, {"Content-Type": meta["mime"] if pic else "application/octet-stream",
                               "Content-Disposition": "inline" if pic else "attachment",
                               "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store",
                               "Content-Security-Policy": "sandbox; default-src 'none'"}
    elif method == "POST":
        if parts == ["links"]:
            return 201, f.link_make(pid)
        if len(parts) == 2 and parts[0] == "links" and parts[1] in ("look", "accept"):
            code = body().get("code")
            return 200, (f.link_look if parts[1] == "look" else f.link_accept)(pid, code)
        if len(parts) == 2 and parts[1] == "messages":
            return 201, f.send(pid, parts[0], body())
        if len(parts) == 2 and parts[1] == "read":
            return 200, f.read(pid, parts[0], body().get("at"))
    elif method == "DELETE":
        if len(parts) == 2 and parts[0] == "links":
            f.link_cancel(pid, parts[1])
            return 200, {"cancelled": True}
        if len(parts) == 2 and parts[0] == "messages":
            return 200, f.delete(pid, parts[1])
        if len(parts) == 1:
            f.remove(pid, parts[0])
            return 200, {"removed": True}
    raise FriendsError(404, "unknown path", "not_found")
