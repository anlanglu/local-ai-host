"""Skills: instructions a person adds to their own agents (owner, 2026-12-28: "I want to have a nice menu in the app
that adds skills to my agents"). A skill is a folder with a SKILL.md (a name, when to use it, how to do it) and maybe
files it uses, the open format Anthropic publishes its own in (agentskills.io).

How it fits together
  * Who. Every key has its own. They live here, like connected servers (local_ai_connect.py), so the app, the chat page,
    schedules, Everything and tasks from other AI apps all have them without sending anything along.
  * Sealed. One file per skill, sealed to the key with local_ai_vault, in ~/.local_ai/skills/<sha256(key)>.<id>.sealed.
    Only a request carrying that key opens it; a replaced key takes them along (rekey, called by the router).
  * Where from. The catalog (skills-catalog.json: skills somebody here read and ran, each file pinned by its sha256), a
    public GitHub repo (read at one commit, shown to the person before it is added, and saved as it was shown), or the
    person's own words. Nothing is ever updated by itself: what was read is what runs.
  * The agent. The switched-on ones are written into the task's own OpenCode settings folder (never the work folder, so
    they aren't in the results), where OpenCode lists each name and description and loads the rest when it is asked to
    (local_ai_agent.py, SKILLS_RULES). SKILL.md's header is written anew (skill_md): some fields of other programs, such
    as "disable-model-invocation", would hide it, and what the list shows is then what the agent sees.
"""

from __future__ import annotations

import base64
import concurrent.futures
import contextlib
import fcntl
import hashlib
import json
import logging
import os
import re
import threading
import time
import urllib.parse
from pathlib import Path, PurePosixPath

import local_ai_connect

try:
    import local_ai_vault as vault
except ImportError:  # pragma: no cover
    vault = None

log = logging.getLogger("tasks-skills")

STORE = Path(os.environ.get("LOCAL_AI_SKILLS_STORE", str(Path.home() / ".local_ai" / "skills")))
CATALOG = Path(__file__).resolve().parent / "skills-catalog.json"
API, RAW = "https://api.github.com", "https://raw.githubusercontent.com"      # the selftest points them at a stand-in
MAX_SKILLS = 30                       # per key; every one switched on costs each request its name and description
MAX_BYTES = 2 * 1024 * 1024           # one skill, all its files
MAX_FILES = 200
MAX_TEXT = 100_000                    # SKILL.md
MAX_DESC = 1024                       # the format's own limit
MAX_NAME = 64
MAX_CHOICES = 300                     # skills listed for a repo that has several
RETRY_S = (0.3, 1, 2, 4)              # waits before asking GitHub again
MAX_TREE = 12 * 1024 * 1024           # GitHub's list of a repo's files
ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,63}$")
REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
RESERVED = {"opencode", "report"}     # OpenCode's own


class SkillError(Exception):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


# ------------------------------------------------------------------------------------------------ SKILL.md

def slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", str(name or "").lower()).strip("-")[:MAX_NAME].strip("-")


def _scalar(raw: str) -> str:
    raw = raw.strip()
    if len(raw) > 1 and raw[0] == raw[-1] == '"':
        try:
            return str(json.loads(raw, strict=False))
        except ValueError:
            return raw[1:-1]
    if len(raw) > 1 and raw[0] == raw[-1] == "'":
        return raw[1:-1].replace("''", "'")
    return raw


def parse_md(text: str) -> tuple:
    """(header, body) of a SKILL.md. The header is YAML; only its top-level text values are read (name, description,
    license), in the forms people write them: on one line, quoted, folded (> or |) or carried on in indented lines."""
    text = text.lstrip("﻿").replace("\r\n", "\n")
    m = re.match(r"^---[ \t]*\n(.*?)\n---[ \t]*(?:\n|$)", text, re.S)
    if not m:
        return {}, text
    head, key, parts = {}, "", []

    def done():
        if key:
            first = parts[0].strip()
            if re.match(r"^[>|][+-]?\d?$", first):
                head[key] = ("\n" if first[0] == "|" else " ").join(p.strip() for p in parts[1:]).strip()
            else:
                head[key] = _scalar(" ".join(p.strip() for p in parts if p.strip()))
    for line in m.group(1).split("\n"):
        top = re.match(r"^([A-Za-z][\w-]*):(?:[ \t]+(.*)|)$", line)
        if top:
            done()
            key, parts = top.group(1).lower(), [top.group(2) or ""]
        elif key and (not line.strip() or line[0] in " \t"):
            parts.append(line)
    done()
    return head, text[m.end():]


def skill_md(rec: dict) -> str:
    """The SKILL.md the agent gets: its id and description as the list shows them, then the text as it was added."""
    return "---\nname: %s\ndescription: %s\n---\n\n%s\n" % (
        rec["id"], json.dumps(rec["description"], ensure_ascii=False), rec["text"].strip())


def one_line(s: str, cap: int) -> str:
    s = " ".join("".join(c if c.isprintable() else " " for c in str(s or "")).split())
    return s if len(s) <= cap else s[:cap - 1].rstrip() + "…"


def safe_path(p: str) -> bool:
    q = PurePosixPath(p)
    return bool(p) and not q.is_absolute() and "\\" not in p and p.isprintable() and len(p) <= 300 and all(
        x not in ("", ".", "..") for x in p.split("/"))


# ------------------------------------------------------------------------------------------------ GitHub

def _get(url: str, cap: int, accept: str = "") -> bytes:
    """_get_once, tried again when GitHub or the way there has a hiccup (it sends a 503 now and then)."""
    for wait in RETRY_S:
        try:
            return _get_once(url, cap, accept)
        except SkillError as e:
            if e.status != 502:
                raise
        time.sleep(wait)
    return _get_once(url, cap, accept)


def _get_once(url: str, cap: int, accept: str) -> bytes:
    """One of GitHub's two addresses, over the same checked connection as connected servers, at most `cap` bytes."""
    conn, path = local_ai_connect.open_pinned(url, 30)
    try:
        conn.request("GET", path, headers={"User-Agent": "local-ai-host/1.0 (skills)", **({"Accept": accept} if accept else {})})
        r = conn.getresponse()
        data = r.read(cap + 1)
        status, left, reset = r.status, r.getheader("x-ratelimit-remaining"), r.getheader("x-ratelimit-reset")
    except (OSError, local_ai_connect.http.client.HTTPException) as e:
        raise SkillError(502, "The host couldn't reach GitHub: %s" % e)
    finally:
        conn.close()
    if status in (403, 429) and left == "0":
        mins = max(1, int((float(reset or 0) - time.time()) // 60) + 1)
        raise SkillError(429, "GitHub allows only so many look-ups an hour from this host. Try again in %d minute%s." % (mins, "" if mins == 1 else "s"))
    if status == 404 or status == 422:
        raise SkillError(404, "GitHub has nothing at that address. A private repo can't be read from here.")
    if status == 409:
        raise SkillError(404, "That repo is empty.")
    if status != 200:
        raise SkillError(502, "GitHub answered HTTP %d." % status)
    if len(data) > cap:
        raise SkillError(413, "That is too big to add.")
    return data


def parse_link(link: str) -> tuple:
    """(owner/repo, ref, path) from what people paste: a repo's page, a folder's, a SKILL.md's, or just owner/repo."""
    link = str(link or "").strip()
    if REPO_RE.match(link):
        return link, "", ""
    if "://" not in link:
        link = "https://" + link
    u = urllib.parse.urlsplit(link)
    parts = [urllib.parse.unquote(p) for p in u.path.split("/") if p]
    host = (u.hostname or "").lower()
    if u.scheme != "https" or host not in ("github.com", "www.github.com", "raw.githubusercontent.com") or len(parts) < 2:
        raise SkillError(400, "Paste a GitHub address, for example https://github.com/anthropics/skills")
    repo, rest = "%s/%s" % (parts[0], re.sub(r"\.git$", "", parts[1])), parts[2:]
    if host.startswith("raw."):
        rest = ["blob"] + (rest[2:] if rest[:2] == ["refs", "heads"] else rest)
    ref = path = ""
    if rest[:1] in (["tree"], ["blob"]) and len(rest) > 1:
        ref, path = rest[1], "/".join(rest[2:])
    elif rest:
        raise SkillError(400, "That GitHub page isn't a repo, a folder or a SKILL.md file.")
    path = re.sub(r"(^|/)SKILL\.md$", "", path)
    if not REPO_RE.match(repo) or (path and not safe_path(path)) or not re.match(r"^[\w.\-]{0,100}$", ref):
        raise SkillError(400, "Paste a GitHub address, for example https://github.com/anthropics/skills")
    return repo, ref, path


class GitHub:
    def __init__(self):
        self.trees: dict = {}          # (repo, commit) -> (when, entries): looking and then adding asks GitHub once
        self.lock = threading.Lock()

    def commit(self, repo: str, ref: str) -> str:
        sha = _get("%s/repos/%s/commits/%s" % (API, repo, urllib.parse.quote(ref or "HEAD", safe="")), 1000,
                   "application/vnd.github.sha").decode("ascii", "replace").strip()
        if not SHA_RE.match(sha):
            raise SkillError(502, "GitHub's answer made no sense.")
        return sha

    def tree(self, repo: str, sha: str) -> list:
        with self.lock:
            hit = self.trees.get((repo, sha))
        if hit and time.time() - hit[0] < 1800:
            return hit[1]
        try:
            d = json.loads(_get("%s/repos/%s/git/trees/%s?recursive=1" % (API, repo, sha), MAX_TREE))
            out = [(str(e["path"]), int(e.get("size") or 0)) for e in d["tree"]
                   if e.get("type") == "blob" and e.get("mode") != "120000"]     # links to elsewhere are left out
        except (ValueError, KeyError, TypeError):
            raise SkillError(502, "GitHub's answer made no sense.")
        with self.lock:
            self.trees[(repo, sha)] = (time.time(), out)
            for k in sorted(self.trees, key=lambda k: self.trees[k][0])[:-8]:
                del self.trees[k]
        return out

    @staticmethod
    def raw(repo: str, sha: str, path: str, cap: int) -> bytes:
        return _get("%s/%s/%s/%s" % (RAW, repo, sha, urllib.parse.quote(path)), cap)


def skill_files(entries: list, path: str) -> list:
    """[(path in the skill, size)] of the skill in the folder `path` ("" = the whole repo)."""
    pre = path + "/" if path else ""
    out = [(p[len(pre):], n) for p, n in entries if p.startswith(pre)]
    if not any(p == "SKILL.md" for p, _ in out):
        raise SkillError(404, "There is no SKILL.md there.")
    if not path:                        # a repo that is one skill: not its own housekeeping
        out = [(p, n) for p, n in out if not p.startswith((".git", ".github/"))]
    if any(not safe_path(p) for p, _ in out):
        raise SkillError(400, "That skill has a file whose name can't be used.")
    if len(out) > MAX_FILES or sum(n for _, n in out) > MAX_BYTES:
        raise SkillError(413, "That skill is too big: at most %d files and %d MB." % (MAX_FILES, MAX_BYTES >> 20))
    return sorted(out)


def text_of(data: bytes) -> str:
    try:
        s = data.decode("utf-8")
    except UnicodeDecodeError:
        raise SkillError(400, "Its SKILL.md isn't plain text.")
    if len(s) > MAX_TEXT:
        raise SkillError(413, "Its SKILL.md is too long: at most %s characters." % format(MAX_TEXT, ","))
    return s


# ------------------------------------------------------------------------------------------------ storage

@contextlib.contextmanager
def owner_lock(owner: str):
    """One person's skills, one writer at a time, in the task server and the router (rekey)."""
    d = STORE / ".locks"
    d.mkdir(parents=True, exist_ok=True)
    os.chmod(STORE, 0o700)
    fd = os.open(str(d / owner), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def _file(owner: str, sid: str) -> Path:
    return STORE / f"{owner}.{sid}.sealed"


def _aad(owner: str, sid: str) -> bytes:
    return f"skill:{owner}:{sid}".encode()


def _ids(owner: str) -> list:
    return sorted(p.name[len(owner) + 1:-len(".sealed")] for p in STORE.glob(f"{owner}.*.sealed"))


def _open(key: str, owner: str, sid: str) -> dict:
    return json.loads(vault.open_blob(key, _file(owner, sid).read_bytes(), _aad(owner, sid)))


def _save(pub: str, owner: str, rec: dict) -> Path:
    path = _file(owner, rec["id"])
    tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as f:
        f.write(vault.seal(pub, json.dumps(rec).encode(), _aad(owner, rec["id"])))
    os.replace(tmp, path)
    return path


def available() -> bool:
    return vault is not None and bool(getattr(vault, "AVAILABLE", False))


def rekey(old_key: str, new_key: str, commit=None) -> dict:
    """A key is being replaced (local_ai_keys): its skills go to the new one. As in local_ai_connect.rekey, the new
    files are written, commit() saves the key, then the old ones go; a commit() that fails leaves everything as it was."""
    if not available():
        if commit:
            commit()
        return {"moved": []}
    old, new = local_ai_connect.owner_of(old_key), local_ai_connect.owner_of(new_key)
    pub, written, moved = vault.pub_for(new_key), [], []
    with owner_lock(old):
        try:
            for sid in _ids(old):
                try:
                    rec = _open(old_key, old, sid)
                except Exception as e:      # damaged: it couldn't be used before either
                    log.warning("skill %s does not open with the key being replaced (%s): left as it is", sid, e)
                    continue
                written.append(_save(pub, new, rec))
                moved.append(sid)
            if commit:
                commit()
        except Exception:
            for p in written:
                p.unlink()
            raise
        for sid in moved:
            _file(old, sid).unlink()
    return {"moved": moved}


class Skills:
    def __init__(self):
        self.github = GitHub()
        self._catalog = (None, [])

    # -- the catalog -------------------------------------------------------------------------------

    def catalog(self) -> list:
        """skills-catalog.json, read again when it changes (a pull brings a new one)."""
        try:
            m = CATALOG.stat().st_mtime_ns
            if self._catalog[0] != m:
                self._catalog = (m, json.loads(CATALOG.read_text())["skills"])
        except (OSError, ValueError, KeyError) as e:
            log.warning("the skills catalog can't be read: %s", e)
        return self._catalog[1]

    def catalog_view(self) -> list:
        return [{k: c[k] for k in ("id", "title", "title_zh", "about", "about_zh", "group", "group_zh", "symbol", "by", "license")}
                | {"url": self._url(c["repo"], c["commit"], c["path"])} for c in self.catalog()]

    @staticmethod
    def _url(repo: str, commit: str, path: str) -> str:
        return "https://github.com/%s/tree/%s%s" % (repo, commit, "/" + urllib.parse.quote(path) if path else "")

    # -- a person's own ----------------------------------------------------------------------------

    def _need(self, key: str) -> str:
        if not available():
            raise SkillError(503, "The host can't keep skills right now: its encryption library is missing.")
        return local_ai_connect.owner_of(key)

    def _load(self, key: str, owner: str, sid: str) -> dict:
        if not ID_RE.match(sid or "") or not _file(owner, sid).exists():
            raise SkillError(404, "You have no such skill.")
        try:
            return _open(key, owner, sid)
        except Exception:
            raise SkillError(500, "This skill's file is damaged. Remove it and add it again.")

    @staticmethod
    def view(rec: dict, whole: bool = False) -> dict:
        v = {k: rec.get(k) for k in ("id", "name", "description", "on", "added", "source")}
        v["files"] = 1 + len(rec["files"])
        v["bytes"] = len(rec["text"].encode()) + sum(f["size"] for f in rec["files"])
        v["own"] = not rec.get("source")
        if whole:
            v["text"] = rec["text"]
            v["file_list"] = [{"path": f["path"], "size": f["size"]} for f in rec["files"]]
        return v

    def _all(self, key: str) -> list:
        if not available():
            return []
        owner, out = local_ai_connect.owner_of(key), []
        for sid in _ids(owner):
            try:
                out.append(_open(key, owner, sid))
            except Exception as e:
                log.warning("a skill file doesn't open: %s (%s)", sid, e)
        return sorted(out, key=lambda r: r["name"].lower())

    def list(self, key: str) -> dict:
        return {"skills": [self.view(r) for r in self._all(key)], "catalog": self.catalog_view(), "max": MAX_SKILLS,
                "max_text": MAX_TEXT, "max_description": MAX_DESC}

    def get(self, key: str, sid: str) -> dict:
        return self.view(self._load(key, self._need(key), sid), True)

    def active(self, key: str) -> list:
        """What an agent task gets: [{id, name, files: [(path, bytes)]}] of the ones switched on."""
        out = []
        for r in self._all(key):
            if r.get("on"):
                out.append({"id": r["id"], "name": r["name"], "files": [("SKILL.md", skill_md(r).encode())] +
                            [(f["path"], base64.b64decode(f["data"])) for f in r["files"]]})
        return out

    # -- adding ------------------------------------------------------------------------------------

    def look(self, args: dict) -> dict:
        """What is at a GitHub address, before anything is added: {"choices": [...]} for a repo with several skills, else
        {"skill": {...}} with its whole text, so the person can read what their agent would be told."""
        if isinstance(args.get("catalog"), str):
            c = next((c for c in self.catalog() if c["id"] == args["catalog"]), None)
            if not c:
                raise SkillError(404, "That skill isn't on the list.")
            repo, commit, path = c["repo"], c["commit"], c["path"]
            files = [(f["path"], f["size"]) for f in c["files"]]
        else:
            repo, ref, path = parse_link(args.get("url"))
            if isinstance(args.get("path"), str):
                path = args["path"]
            commit = ref if SHA_RE.match(ref) else self.github.commit(repo, ref)
            entries = self.github.tree(repo, commit)
            pre = path + "/" if path else ""
            if not any(p == pre + "SKILL.md" for p, _ in entries):
                found = sorted(p[:-len("/SKILL.md")] for p, _ in entries if p.startswith(pre) and p.endswith("/SKILL.md"))
                if not found:
                    raise SkillError(404, "There is no skill there: no folder with a SKILL.md.")
                if len(found) > 1:
                    return {"repo": repo, "commit": commit, "url": self._url(repo, commit, ""), "more": max(0, len(found) - MAX_CHOICES),
                            "choices": [{"path": p, "name": p.rsplit("/", 1)[-1]} for p in found[:MAX_CHOICES]]}
                path = found[0]
            files = skill_files(entries, path)
        head, body = parse_md(text_of(self.github.raw(repo, commit, (path + "/" if path else "") + "SKILL.md", MAX_TEXT * 4)))
        return {"skill": {"id": self._id(head.get("name") or path.rsplit("/", 1)[-1] or repo.split("/")[1]),
                          "name": one_line(head.get("name") or path.rsplit("/", 1)[-1] or repo.split("/")[1], MAX_NAME),
                          "description": one_line(head.get("description"), MAX_DESC), "text": body.strip(),
                          "repo": repo, "commit": commit, "path": path, "url": self._url(repo, commit, path),
                          "files": len(files), "bytes": sum(n for _, n in files),
                          "file_list": [{"path": p, "size": n} for p, n in files if p != "SKILL.md"]}}

    @staticmethod
    def _id(name: str) -> str:
        sid = slug(name)
        if not sid:                         # a name in Chinese, say
            sid = "skill-" + hashlib.sha256(str(name).encode()).hexdigest()[:8]
        return "my-" + sid if sid in RESERVED else sid

    def add(self, key: str, args: dict) -> dict:
        """{catalog: id}, {repo, commit, path} as `look` gave them, or the person's own {name, description, text}."""
        owner = self._need(key)
        source, title, want = None, "", {}
        if isinstance(args.get("catalog"), str):
            c = next((c for c in self.catalog() if c["id"] == args["catalog"]), None)
            if not c:
                raise SkillError(404, "That skill isn't on the list.")
            source = {"repo": c["repo"], "commit": c["commit"], "path": c["path"], "catalog": c["id"]}
            title, want = c["title"], {f["path"]: f["sha256"] for f in c["files"]}
            files = [(f["path"], f["size"]) for f in c["files"]]
        elif args.get("repo"):
            repo, commit, path = (str(args.get(k) or "") for k in ("repo", "commit", "path"))
            if not REPO_RE.match(repo) or not SHA_RE.match(commit) or (path and not safe_path(path)):
                raise SkillError(400, "Look at the skill first, then add it.")
            source = {"repo": repo, "commit": commit, "path": path}
            files = skill_files(self.github.tree(repo, commit), path)
        if source:
            pre = source["path"] + "/" if source["path"] else ""
            with concurrent.futures.ThreadPoolExecutor(6) as pool:      # each at most as big as the list said
                got = dict(zip([p for p, _ in files], pool.map(
                    lambda f: self.github.raw(source["repo"], source["commit"], pre + f[0], f[1]), files)))
            if want and any(hashlib.sha256(b).hexdigest() != want[p] for p, b in got.items()):
                raise SkillError(502, "GitHub sent something other than what was checked for this list. Nothing was added.")
            head, body = parse_md(text_of(got.pop("SKILL.md")))
            source["url"] = self._url(source["repo"], source["commit"], source["path"])
            name = head.get("name") or source["path"].rsplit("/", 1)[-1] or source["repo"].split("/")[1]
            sid = self._id(name)
            rec = {"id": sid, "name": one_line(title or name, MAX_NAME), "description": one_line(head.get("description"), MAX_DESC),
                   "text": body.strip(), "source": source,
                   "files": [{"path": p, "size": len(b), "data": base64.b64encode(b).decode()} for p, b in sorted(got.items())]}
            if not rec["description"]:
                raise SkillError(400, "Its SKILL.md doesn't say when to use it (no description), so the agent would never pick it.")
        else:
            rec = self._own(args, {})
            sid = rec["id"] = self._id(rec["name"])
        with owner_lock(owner):
            ids = _ids(owner)
            if not source and sid in ids:
                raise SkillError(409, "You already have a skill with that name.")
            if sid not in ids and len(ids) >= MAX_SKILLS:
                raise SkillError(429, "You have %d skills, the most a key can have. Remove one first." % len(ids))
            if source and sid in ids:
                old = self._load(key, owner, sid)
                src = old.get("source") or {}
                if (src.get("repo"), src.get("path")) != (source["repo"], source["path"]) and args.get("replace") is not True:
                    raise SkillError(409, "You already have a skill named “%s” from somewhere else. Remove that one first." % old["name"])
            rec.update(on=True, added=int(time.time() * 1000))
            _save(vault.pub_for(key), owner, rec)
        log.info("skill added for %s: %s", owner[:8], "own" if not source else "catalog" if want else "github")
        return self.view(rec, True)

    @staticmethod
    def _own(args: dict, old: dict) -> dict:
        """A skill in the person's own words. A whole SKILL.md may be pasted as the text: its header fills what is empty."""
        for k in ("name", "description", "text"):
            if args.get(k) is not None and not isinstance(args[k], str):
                raise SkillError(400, "%s must be text" % k)
        now = {k: args[k] if args.get(k) is not None else old.get(k) or "" for k in ("name", "description", "text")}
        head, body = parse_md(now["text"])
        name = one_line(now["name"] or head.get("name"), 10_000)
        desc = one_line(now["description"] or head.get("description"), 100_000)
        body = body.strip()
        if not name or not desc or not body:
            raise SkillError(400, "A skill needs a name, when to use it, and its instructions.")
        if len(name) > MAX_NAME or len(desc) > MAX_DESC or len(body) > MAX_TEXT:
            raise SkillError(413, "Too long: at most %d characters for the name, %s for when to use it and %s for the instructions."
                             % (MAX_NAME, format(MAX_DESC, ","), format(MAX_TEXT, ",")))
        return {"name": name, "description": desc, "text": body, "source": None, "files": []}

    def update(self, key: str, sid: str, args: dict) -> dict:
        """{on}, and for a person's own skill its name, description and text (its id stays)."""
        owner = self._need(key)
        with owner_lock(owner):
            rec = self._load(key, owner, sid)
            if any(k in args for k in ("name", "description", "text")):
                if rec.get("source"):
                    raise SkillError(400, "Only a skill you wrote yourself can be changed.")
                rec.update(self._own(args, rec))
            if "on" in args:
                if not isinstance(args["on"], bool):
                    raise SkillError(400, "on must be true or false")
                rec["on"] = args["on"]
            _save(vault.pub_for(key), owner, rec)
        return self.view(rec, True)

    def remove(self, key: str, sid: str) -> None:
        owner = self._need(key)
        if not ID_RE.match(sid or ""):
            raise SkillError(404, "You have no such skill.")
        with owner_lock(owner):
            try:
                _file(owner, sid).unlink()
            except FileNotFoundError:
                raise SkillError(404, "You have no such skill.")


def write_into(folder: Path, skills: list) -> None:
    """The task's OpenCode settings folder gets skills/<id>/... (local_ai_agent._prepare)."""
    for s in skills:
        root = folder / "skills" / s["id"]
        for path, data in s["files"]:
            if not safe_path(path):         # checked when it was added; never write outside the folder
                continue
            dest = root / path
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            dest.write_bytes(data)
