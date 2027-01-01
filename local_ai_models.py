#!/usr/bin/env python3
"""Which model settings (*.conf) count on this host. They come from two places:

  model-config/*.conf               the ones in this repo. One with OPTIONAL=yes counts only where a host asks for it.
  ~/.local_ai/model-config/*.conf   this host's own, for a model that isn't in the repo (an update never touches them;
                                    one with the same name takes the repo's place)

~/.local_ai/models.json chooses:  {"use": ["qwen9b"]}   exactly these
                                  {"also": ["qwen9b"]}  the usual ones and these
Without it: every one that isn't optional. setup/newhost.py writes the file on a new host; a change counts after
`local-ai-router.sh queue-restart`. Used by the router, the launcher (local-ai-serve.sh) and the statistics.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

REPO_DIR = Path(__file__).resolve().parent / "model-config"
OWN_DIR = Path.home() / ".local_ai" / "model-config"
CHOICE = Path.home() / ".local_ai" / "models.json"


def optional(path: Path) -> bool:
    return bool(re.search(r"(?m)^OPTIONAL=\"?yes\"?\s*$", path.read_text()))


def conf_files(repo: Path | None = None, own: Path | None = None, choice: Path | None = None) -> list:
    """The conf files that count, by name. A name in models.json that no file has is left out."""
    found = {p.stem: p for d in (repo or REPO_DIR, own or OWN_DIR) for p in sorted(Path(d).glob("*.conf"))}
    try:
        c = json.loads(Path(choice or CHOICE).read_text())
    except (OSError, ValueError):
        c = {}
    c = c if isinstance(c, dict) else {}
    names = [k for k in ("use", "also") if isinstance(c.get(k), list)]
    mine = {p.stem for p in Path(own or OWN_DIR).glob("*.conf")}
    if "use" in names:
        on = set(map(str, c["use"]))
    else:
        on = {k for k, p in found.items() if k in mine or not optional(p)} | set(map(str, c.get("also") or []) if "also" in names else ())
    return [found[k] for k in sorted(found) if k in on]


def conf_file(key: str) -> Path | None:
    return next((p for p in conf_files() if p.stem == key), None)


def any_file(key: str) -> Path | None:
    """Also one that doesn't count here: the launcher starts what it is told to (a benchmark of a new model)."""
    return next((p for p in (OWN_DIR / f"{key}.conf", REPO_DIR / f"{key}.conf") if p.is_file()), None) if re.match(r"^[A-Za-z0-9_-]+$", key) else None


if __name__ == "__main__":                      # the launcher asks: a name -> its file, nothing -> all names
    if len(sys.argv) > 1:
        f = any_file(sys.argv[1])
        print(f or "")
        sys.exit(0 if f else 1)
    print(" ".join(p.stem for p in conf_files()))
