"""A key goes for good: what the host has about its person goes with it.

Two ways here: the person deletes their own key (DELETE /v1/key, "Delete My Key" in the app and on the
chat page), or the host's owner removes it (POST /v1/keys/remove, or `local-ai-router.sh key rm NAME`).

At once: the key's entry (it stops working), connected servers, skills, background replies, and everything
about messages between friends (connections, links, waiting messages, the public key). What the media tools
and agent tasks made is sealed to the key, so nobody can open it any more; those services delete it within
48 hours, as they always do.

The usage numbers stay, without the name: in the logs it is overwritten by a made-up one of the same length
("~" and some digits), in place, so nothing that appends to them meanwhile loses a line. Chats and
memory were never on the host; a home base's own copies are deleted there.
"""

from __future__ import annotations

import hashlib
import json
import logging
import mmap
import os
import re
import secrets
import subprocess
import sys
from pathlib import Path

log = logging.getLogger("local-ai-router")
GONE = "~"                                      # how the made-up names start; no key's name may


def made_up(length: int) -> str:
    return (GONE + secrets.token_hex(length // 2 + 1))[:max(1, length)]


def _overwrite(path: Path, rx, group: int, new: bytes) -> int:
    """Each match's group becomes `new` (the same length), in place."""
    try:
        with open(path, "r+b") as f:
            if not path.stat().st_size:
                return 0
            with mmap.mmap(f.fileno(), 0) as m:
                spots = [x.start(group) for x in rx.finditer(m)]
                for at in spots:
                    m[at:at + len(new)] = new
                if spots:
                    m.flush()
                return len(spots)
    except (OSError, ValueError) as e:
        log.warning("the name in %s could not be overwritten: %s", path.name, e)
        return 0


def scrub_logs(folder: Path, name: str) -> dict:
    """{file name: how many times the name was overwritten}"""
    folder, done = Path(folder), {}
    # JSON lines: who a request or job is counted for. json.dumps writes names as plain ASCII
    coded = json.dumps(name)[1:-1].encode()
    new = made_up(len(coded)).encode()
    rx = re.compile(rb'"(?:key|owner|user|client_key)": ?"(' + re.escape(coded) + rb')"')
    for p in sorted(folder.glob("*.jsonl*")):
        if p.is_file():
            done[p.name] = _overwrite(p, rx, 1, new)
    # the services' own logs: the whole word, however it is written there
    forms = {}
    for raw in (name.encode(), coded):
        forms.setdefault(raw, made_up(len(raw)).encode() if raw != coded else new)
    for p in sorted(folder.glob("*.log*")):
        if p.is_file():
            n = 0
            for raw, other in forms.items():
                n += _overwrite(p, re.compile(rb"(?<![A-Za-z0-9_\x80-\xff])(" + re.escape(raw) + rb")(?![A-Za-z0-9_\x80-\xff])"), 1, other)
            done[p.name] = n
    return {k: v for k, v in done.items() if v}


def sealed_files(folder: Path, hashes) -> int:
    """Connected servers and skills: <sha256 of the key>.<id>.sealed, and their locks."""
    n = 0
    for h in hashes:
        if not re.match(r"^[0-9a-f]{64}$", str(h or "")):
            continue
        for p in [*Path(folder).glob(h + ".*"), *(Path(folder) / ".locks").glob(h + ".*")]:
            try:
                p.unlink()
                n += p.suffix == ".sealed"
            except OSError:
                pass
    return n


def person(name: str, meta: dict, *, stores=(), friends=None, jobs=None, logs=None, wait: bool = False) -> dict:
    """After the key's entry is gone. Every part is tried: one that fails is logged and named in "failed"."""
    hashes = [meta.get("hash")] + list(meta.get("replaced") or [])
    out: dict = {"failed": []}

    def part(what, fn):
        try:
            out[what] = fn()
        except Exception as e:  # noqa: BLE001
            log.error("deleting a key's %s failed: %s", what, type(e).__name__)
            out["failed"].append(what)
    part("sealed", lambda: sum(sealed_files(s, hashes) for s in stores))
    if friends is not None:
        part("friends", lambda: friends.forget(hashes))
    if jobs is not None:
        part("replies", lambda: jobs.forget(name))
    if logs is not None:
        part("logs", lambda: scrub_apart(logs, name, wait))
    return out


def scrub_apart(folder: Path, name: str, wait: bool = False):
    """scrub_logs in a process of its own: hundreds of MB, and the router goes on meanwhile. The name goes in by
    stdin: everyone on the Mac can read a process's arguments."""
    p = subprocess.Popen([sys.executable, os.path.abspath(__file__), str(folder)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE if wait else subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    if wait:
        return json.loads(p.communicate(name.encode(), timeout=120)[0] or b"{}")
    p.stdin.write(name.encode())
    p.stdin.close()
    return "started"


def name_hash(same: str) -> str:
    """What is left of a deleted key's name, so that nobody gets it again: a hash."""
    return "h:" + hashlib.sha256(("local-ai-name:" + same).encode()).hexdigest()


if __name__ == "__main__":
    who = sys.stdin.buffer.read().decode()
    if len(sys.argv) == 2 and who.strip():
        print(json.dumps(scrub_logs(Path(sys.argv[1]), who)))
