#!/usr/bin/env python3
"""Serve the website's files with CORS headers, on port 8198 (Funnel path /status).

The site may also be served from elsewhere (GitHub Pages), where the status page fetches status.json cross-origin from this
host's Funnel URL. Python's stock http.server sends no CORS headers, so those fetches would be blocked. This wrapper adds
`Access-Control-Allow-Origin: *` to every response.

On any host but the one the website was written for (setup/HOST_URL), people get that host's own chat page: the same
files with its address and name (~/.local_ai/host.json) in place of the first host's, a plain icon, and only the chat; the
pages about the first host (its status, its models, its setup) lead to the chat.

Run by the launchd job local-ai-site (see launchd/ in this repo). Serves only the public site's folder and needs no
secrets. `serve_site.py selftest` checks it.
"""

import functools
import html
import io
import json
import sys
import threading
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

import local_ai_site

HERE = Path(__file__).resolve().parent
SITE_DIR = str(HERE.parent / "timeshare-website")
PLAIN = HERE / "setup" / "files" / "site"           # the icon of a host that isn't the first one
HOST_URL = HERE / "setup" / "HOST_URL"
APP_GUIDE = "https://luckysourdough.com/app/"       # how to run a host and a home base: the app's own pages
PORT = 8198
ABOUT_FIRST = ("/", "/index.html", "/stats.html")   # about the first host
NOT_HERE = ("/CNAME", "/local-ai-host.json", "/README.md", "/learn.js", "/media.js", "/privacy.js", "/usage.js")


class Site:
    """Whose page this is, and what that changes in the files. Read at every start."""

    def __init__(self, url=None, conf=None, first=None):
        try:
            first = first or HOST_URL.read_text().strip()
        except OSError:
            first = ""
        self.url = url or local_ai_site.public_url()
        self.first = not first or self.url == first
        name = (conf if conf is not None else local_ai_site.conf()).get("name")
        name = " ".join(name.split())[:60] if isinstance(name, str) and name.strip() else "Local AI"
        at = urlsplit(self.url).netloc
        h, j = html.escape(name), json.dumps(name, ensure_ascii=False)[1:-1]
        self.swaps = {
            ".html": [(first, self.url), ("Lucky &amp; Sourdough’s Intelligence Server", h), ("Lucky 与 Sourdough 的智能服务器", h), ("Lucky &amp; Sourdough", h),
                      ("Lucky 与 Sourdough", h), ("Lucky and Sourdough", h), (" · luckysourdough.com", ""), ("luckysourdough.com", at),
                      ('href="index.html#setup"', 'href="%shost.html"' % APP_GUIDE), ('href="index.html"', 'href="chat.html"'),
                      ("← Server Status", ""), ("← 服务器状态", "")],
            ".js": [(first, self.url), ("Lucky & Sourdough", j), ("luckysourdough.com", at)],
            ".webmanifest": [("Lucky & Sourdough Chat", j)],
        }

    def text(self, path, data):
        """A page or script of the site, as this host's."""
        pairs = self.swaps.get(Path(path).suffix)
        if self.first or not pairs:
            return data
        s = data.decode("utf-8")
        s = s.replace(APP_GUIDE, "\0")              # the app's own pages are the same for every host
        for a, b in pairs:
            s = s.replace(a, b)
        return s.replace("\0", APP_GUIDE).encode("utf-8")


class CORSRequestHandler(SimpleHTTPRequestHandler):
    """Static file handler that allows any origin to read the files."""

    site = None

    def log_message(self, fmt, *args):
        if self.site is None or not self.site.first:
            return                                  # a small host needs no log of who opened its page
        super().log_message(fmt, *args)

    def end_headers(self):
        # Static snapshots; short-lived so browsers re-check often.
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, HEAD, OPTIONS")
        self.send_header("Access-Control-Allow-Headers", "*")
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def do_OPTIONS(self):  # noqa: N802 (simple preflight support)
        self.send_response(204)
        self.end_headers()

    def send_head(self):
        """GET and HEAD. Another host's copy of the page is made here, file by file."""
        path = urlsplit(self.path).path
        if self.site.first:
            return super().send_head()
        if path in ABOUT_FIRST:
            self.send_response(302)
            self.send_header("Location", "chat.html")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return None
        if path in NOT_HERE or path.startswith(("/.", "/app/")):
            self.send_error(404)
            return None
        f = PLAIN / path[1:]
        if "/" not in path[1:] and path[1:] and f.is_file():
            data = f.read_bytes()
        elif Path(path).suffix in self.site.swaps:
            try:
                data = self.site.text(path, Path(self.translate_path(self.path)).read_bytes())
            except OSError:
                self.send_error(404)
                return None
        else:
            return super().send_head()
        self.send_response(200)
        self.send_header("Content-Type", self.guess_type(path))
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        return io.BytesIO(data)


def server(site, port=PORT, folder=SITE_DIR):
    h = type("Handler", (CORSRequestHandler,), {"site": site})
    h.extensions_map = dict(SimpleHTTPRequestHandler.extensions_map, **{".webmanifest": "application/manifest+json"})
    return ThreadingHTTPServer(("127.0.0.1", port), functools.partial(h, directory=folder))


def selftest():
    import http.client
    n = 0

    def ok(cond, what):
        nonlocal n
        assert cond, what
        n += 1

    def ask(srv, path, method="GET"):
        c = http.client.HTTPConnection("127.0.0.1", srv.server_address[1], timeout=10)
        c.request(method, path)
        r = c.getresponse()
        d = r.read()
        c.close()
        return r.status, d, dict(r.getheaders())
    mine = "https://garden.tail1234.ts.net"
    for first in (True, False):
        site = Site(url=HOST_URL.read_text().strip() if first else mine, conf={"name": 'Tom\'s "Garden" & <Co>'})
        srv = server(site, 0)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            st, page, h = ask(srv, "/chat.html?r=5")
            js, sw, man, icon = (ask(srv, "/" + f)[1] for f in ("chat.js", "chat-sw.js", "chat.webmanifest", "logo.png"))
            ok(st == 200 and h["Access-Control-Allow-Origin"] == "*" and h["Cache-Control"] == "no-store", "the page is served")
            if first:
                ok(page == (Path(SITE_DIR) / "chat.html").read_bytes() and js == (Path(SITE_DIR) / "chat.js").read_bytes()
                   and ask(srv, "/index.html")[0] == 200 and ask(srv, "/app/privacy.html")[0] == (200 if (Path(SITE_DIR) / "app" / "privacy.html").is_file() else 404), "the first host: the files as they are")
                continue
            all_ = b"\n".join((page, js, sw, man)).decode()
            left = [w for w in ("Lucky", "Sourdough", "mtplx-host", "taild96075", "sourdough") if w in all_.replace(APP_GUIDE, "")]
            ok(not left, "nothing of the first host is left in another's page: %s" % left)
            ok("Tom&#x27;s &quot;Garden&quot; &amp; &lt;Co&gt;" in page.decode() and "<Co>" not in page.decode() and 'var SITE = "Tom\'s \\"Garden\\" & <Co>"' in js.decode()
               and json.loads(man)["name"] == 'Tom\'s "Garden" & <Co>', "its own name, safely")
            ok(js.decode().count(mine) >= 1 and mine in page.decode() and icon == (PLAIN / "logo.png").read_bytes(), "its own address and a plain icon")
            ok(ask(srv, "/")[0] == 302 and ask(srv, "/index.html")[2]["Location"] == "chat.html" and all(ask(srv, p)[0] == 404 for p in NOT_HERE + ("/.git/config", "/app/privacy.html", "/no.html")),
               "the first host's own pages aren't there")
            st, d, h = ask(srv, "/chat.html", "HEAD")
            ok(st == 200 and d == b"" and int(h["Content-Length"]) == len(page), "HEAD")
        finally:
            srv.shutdown()
            srv.server_close()
    print("selftest: %d checks passed" % n)


def main():
    site = Site()
    print(f"Serving {SITE_DIR} on 127.0.0.1:{PORT} with CORS enabled" + ("" if site.first else f", as {site.url}"))
    server(site).serve_forever()


if __name__ == "__main__":
    selftest() if sys.argv[1:] == ["selftest"] else main()
