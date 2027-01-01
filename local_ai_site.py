"""What a host's owner says about it in ~/.local_ai/host.json, for every service that needs it:

  "name"          what the app and the chat page call the host
  "web"           its own chat page, if it has one on a website (else the host's copy, /status/chat.html)
  "key_requests"  "open": people without an invite may ask for a key (local_ai_keys)

Nothing in there is secret: GET /router/info gives the first two to anyone. Beside it, ~/.local_ai/public-url is
the address people reach this host at (setup/newhost.py writes both).
"""

from __future__ import annotations

import json
import os
import urllib.parse
from pathlib import Path

HOST_FILE = Path.home() / ".local_ai" / "host.json"


def conf(path: Path | None = None) -> dict:
    try:
        d = json.loads(Path(path or HOST_FILE).read_text())
    except (OSError, ValueError):
        return {}
    return d if isinstance(d, dict) else {}


def cors_origins(path: Path | None = None) -> tuple:
    """The websites whose pages may call this host from a browser: the one the chat page is on, with and without
    "www.". LOCAL_AI_CORS_ORIGINS (commas) takes its place."""
    env = os.environ.get("LOCAL_AI_CORS_ORIGINS")
    if env is not None:
        return tuple(o.strip().rstrip("/") for o in env.split(",") if o.strip())
    web = conf(path).get("web")
    u = urllib.parse.urlsplit(web) if isinstance(web, str) else None
    if u is None or u.scheme != "https" or not u.hostname:
        return ()
    port = ":%d" % u.port if u.port else ""
    bare = u.hostname[4:] if u.hostname.startswith("www.") else u.hostname
    return ("https://" + bare + port, "https://www." + bare + port)


def public_url() -> str:
    """This host's public address, for links in answers. Before setup wrote it: the one on this Mac."""
    try:
        u = (Path.home() / ".local_ai" / "public-url").read_text().strip().rstrip("/")
    except OSError:
        u = ""
    return u if u.startswith("https://") else "http://127.0.0.1:8100"
