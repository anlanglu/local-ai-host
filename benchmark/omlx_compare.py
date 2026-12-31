#!/usr/bin/env python3
"""The same checks on two oMLX versions, Homebrew's (old) and one built by setup/omlx-build.sh (new; OMLX_NEW=<version>).
Run on the host with that version's Python (it needs Pillow), one run at a time:

  ~/.local_ai/omlx-<version>/venv/bin/python omlx_compare.py <old|new> <mistral5u|qwen4ou8|glimmerou> [basic,speed,lookup,pics,both]

Own port, own data folder; one 94 GB lease per run (chats wait 5-10 minutes), given back at the end, also when
stopped. Made-up data only. Results: ~/.local_ai/omlx-<version>/test."""
import base64, ctypes, io, json, os, random, shutil, signal, subprocess, sys, threading, time, urllib.request
H = os.path.expanduser("~")
sys.path.insert(0, H + "/repos/local-ai-host")
from local_ai_lease import MemoryLease
VER, KEY = sys.argv[1:3]
NEW = os.environ.get("OMLX_NEW", "0.8.10.dev2")
PARTS = (sys.argv[3] if len(sys.argv) > 3 else "basic,speed,lookup,pics,both").split(",")
BIN = {"old": "/opt/homebrew/opt/omlx/libexec/bin/omlx", "new": H + "/.local_ai/omlx-" + NEW + "/venv/bin/omlx"}[VER]
D = H + "/.local_ai/omlx-" + NEW + "/test"; os.makedirs(D, exist_ok=True); BASE = f"{D}/base-{VER}"; PORT = 8119
C = {}
for l in open(f"{H}/repos/local-ai-host/model-config/{KEY}.conf"):
    if "=" in l and l[0].isupper():
        k, v = l.strip().split("=", 1); C[k] = v.split("#")[0].strip().strip('"')
MODEL = C["MODEL_ID"]
out = {"version": VER, "model": KEY, "at": time.strftime("%F %T")}
def say(*a): print(time.strftime("%H:%M:%S"), *a, flush=True)

lib = ctypes.CDLL("/usr/lib/libproc.dylib")
def foot(pid):
    b = (ctypes.c_uint64 * 64)()
    return b[2 + 7] / 1e9 if lib.proc_pid_rusage(pid, 4, ctypes.byref(b)) == 0 else 0.0
class Peak:
    def __enter__(s): s.v, s.on = foot(srv.pid), True; s.t = threading.Thread(target=s.run, daemon=True); s.t.start(); return s
    def run(s):
        while s.on: s.v = max(s.v, foot(srv.pid)); time.sleep(0.05)
    def __exit__(s, *a): s.on = False; s.t.join()

def ask(messages, timeout=1200, headers=None, **kw):
    body = dict({"model": MODEL, "messages": messages, "stream": True, "stream_options": {"include_usage": True},
                 "max_tokens": 6000, "temperature": 0}, **kw)
    t0 = time.time(); r = {"text": "", "think": "", "tools": {}, "ttft": None, "usage": {}, "error": "", "finish": ""}
    rq = urllib.request.Request(f"http://127.0.0.1:{PORT}/v1/chat/completions", data=json.dumps(body).encode(),
                                headers=dict({"Content-Type": "application/json"}, **(headers or {})))
    try:
        with urllib.request.urlopen(rq, timeout=timeout) as f:
            for l in f:
                if not l.startswith(b"data: ") or l.startswith(b"data: [DONE]"): continue
                v = json.loads(l[6:])
                if v.get("error"): r["error"] = str(v["error"])[:300]
                if v.get("usage"): r["usage"] = v["usage"]
                for c in v.get("choices") or []:
                    d = c.get("delta") or {}
                    if c.get("finish_reason"): r["finish"] = c["finish_reason"]
                    if (d.get("content") or d.get("reasoning_content") or d.get("tool_calls")) and r["ttft"] is None: r["ttft"] = time.time() - t0
                    r["text"] += d.get("content") or ""; r["think"] += d.get("reasoning_content") or ""
                    for tc in d.get("tool_calls") or []:
                        x = r["tools"].setdefault(tc.get("index", 0), {"id": "", "name": "", "args": ""})
                        fn = tc.get("function") or {}
                        x["id"] = x["id"] or tc.get("id") or ""; x["name"] = x["name"] or fn.get("name") or ""; x["args"] += fn.get("arguments") or ""
    except urllib.error.HTTPError as e: r["error"] = f"HTTP {e.code} {e.read()[:300]}"
    except Exception as e: r["error"] = r["error"] or f"{type(e).__name__}: {e}"
    r["s"] = time.time() - t0; u = r["usage"]
    r["n"] = u.get("completion_tokens") or 0; r["prompt"] = u.get("prompt_tokens") or 0
    r["cached"] = (u.get("prompt_tokens_details") or {}).get("cached_tokens") or 0
    r["tps"] = r["n"] / max(0.01, r["s"] - (r["ttft"] or 0))
    return r
def check(name, ok, info=""):
    out.setdefault("checks", {})[name] = bool(ok); say("PASS" if ok else "FAIL", name, str(info)[:260])

def picture(i, code, size=(1280, 800)):
    from PIL import Image, ImageDraw, ImageFont
    rnd = random.Random(i); im = Image.new("RGB", size, tuple(rnd.randrange(150, 256) for _ in range(3))); d = ImageDraw.Draw(im)
    for _ in range(60):
        x, y = rnd.randrange(size[0]), rnd.randrange(size[1])
        d.rectangle([x, y, x + rnd.randrange(20, 160), y + rnd.randrange(10, 70)], outline=tuple(rnd.randrange(200) for _ in range(3)), width=2)
    f = ImageFont.truetype("/System/Library/Fonts/Helvetica.ttc", 90)
    d.rectangle([320, 330, 960, 470], fill="white"); d.text((370, 350), code, fill="black", font=f)
    b = io.BytesIO(); im.save(b, "PNG"); return "data:image/png;base64," + base64.b64encode(b.getvalue()).decode()
def filler(chars, seed):
    rnd = random.Random(seed); w = "river stone lamp orchard violet copper engine paper winter garden signal harbor maple candle bridge silver ocean ladder pocket meadow".split()
    s = []
    n = 0
    while n < chars:
        l = f"Entry {len(s)}: " + " ".join(rnd.choice(w) for _ in range(12)) + "."; s.append(l); n += len(l) + 1
    return "\n".join(s)

def basic():
    r = ask([{"role": "user", "content": "What is 37*43? Reply with the number only."}]); check("arithmetic", "1591" in r["text"], r["text"] or r["error"])
    tools = [{"type": "function", "function": {"name": "get_weather", "description": "Weather in a city", "parameters": {"type": "object", "properties": {"city": {"type": "string"}, "unit": {"type": "string", "enum": ["c", "f"]}}, "required": ["city"]}}}]
    m = [{"role": "user", "content": "What's the weather in Oslo in celsius? Use the tool."}]
    r = ask(m, tools=tools); t = r["tools"].get(0) or {}
    try: a = json.loads(t.get("args") or "{}")
    except ValueError: a = {}
    check("tool call", t.get("name") == "get_weather" and a.get("city", "").lower() == "oslo", t or r["error"] or r["text"])
    m += [{"role": "assistant", "content": r["text"], "tool_calls": [{"id": t.get("id") or "c1", "type": "function", "function": {"name": "get_weather", "arguments": t.get("args") or "{}"}}]},
          {"role": "tool", "tool_call_id": t.get("id") or "c1", "content": '{"temp_c": -7, "sky": "snow"}'}]
    r = ask(m, tools=tools); check("tool result turn", "7" in r["text"], r["text"] or r["error"])
    r = ask([{"role": "user", "content": "用中文一句话说明为什么天空是蓝色的。"}]); check("chinese", any("一" <= c <= "鿿" for c in r["text"]) and "散射" in r["text"], r["text"] or r["error"])
    v = base64.b64encode(open(H + "/repos/local-ai-host/benchmark/fixtures/vision_test.png", "rb").read()).decode()
    r = ask([{"role": "user", "content": [{"type": "image_url", "image_url": {"url": "data:image/png;base64," + v}}, {"type": "text", "text": "What colour is the left half, what colour is the right half, and what text is written? Short."}]}])
    check("vision", "HOTEL42" in r["text"].replace(" ", "").upper() and "red" in r["text"].lower() and "blue" in r["text"].lower(), r["text"] or r["error"])
    for e in (C.get("REASONING_EFFORTS") or "").split():
        r = ask([{"role": "user", "content": "A train leaves at 14:50 and arrives at 17:15. How many minutes is that? Number only."}], reasoning_effort=e)
        check("effort " + e, "145" in r["text"], f"{r['text'][:60]!r} thought {len(r['think'])} chars {r['error']}")
    js = ask([{"role": "user", "content": "Give a JSON object with keys name (string) and age (integer) for a made-up person."}], response_format={"type": "json_schema", "json_schema": {"name": "p", "schema": {"type": "object", "properties": {"name": {"type": "string"}, "age": {"type": "integer"}}, "required": ["name", "age"], "additionalProperties": False}}})
    try: ok = set(json.loads(js["text"])) == {"name", "age"}
    except ValueError: ok = False
    check("json schema", ok, js["text"] or js["error"])

def speed():
    P = "Write a story of about 700 words about a lighthouse keeper and a lost ship. Plain prose."
    rs = [ask([{"role": "user", "content": P + f" Version {i}."}], max_tokens=900, temperature=0.7) for i in range(3)]
    out["prose_tps"] = [round(r["tps"], 1) for r in rs]
    r = ask([{"role": "user", "content": "Count from 1 to 300, separated by spaces."}], max_tokens=1200); out["count_tps"] = round(r["tps"], 1)
    res = [None] * 4; t0 = time.time()
    def one(i): res[i] = ask([{"role": "user", "content": P + f" Keeper number {i}."}], max_tokens=600, temperature=0.7)
    with Peak() as p:
        ts = [threading.Thread(target=one, args=(i,)) for i in range(4)]; [t.start() for t in ts]; [t.join() for t in ts]
    out["four_total_tps"] = round(sum(r["n"] for r in res) / (time.time() - t0), 1); out["four_peak"] = round(p.v, 1)
    check("four at once", all(r["n"] and not r["error"] for r in res), [r["error"] for r in res])
    say("prose", out["prose_tps"], "count", out["count_tps"], "four", out["four_total_tps"], "peak", out["four_peak"])

def lookup():
    """oMLX issue 7337: the same long prompt with and without its saved state must give the same answer."""
    N = 4000 if KEY == "glimmerou" else 7500; rows = random.Random(43).sample(range(100000, 1000000), N); prefix = "".join(f"Job {i}: port_id={v}\n" for i, v in enumerate(rows))
    L = out["lookup"] = []
    for n, ids in enumerate(([317, 1881, 3819, 5663, 7267], [98, 2289, 3977, 5441, 7481], [12, 1444, 4021, 6001, 7300])):
        ids = [i * N // 7500 for i in ids]; want = [rows[i] for i in ids]
        for how, h in (("saved", None), ("saved again", None)) + ((("fresh", {"X-oMLX-Cache": "off"}),) if n == 1 else ()):
            with Peak() as p:
                r = ask([{"role": "user", "content": prefix + f"Return the port_id values for jobs {ids} in order. Reply with only a JSON array of integers."}], headers=h)
            try: got = json.loads(r["text"].strip().strip("`").replace("json", ""))
            except ValueError: got = r["text"][:80]
            right = sum(a == b for a, b in zip(got, want)) if isinstance(got, list) else 0
            L.append({"q": n, "how": how, "right": right, "prompt": r["prompt"], "cached": r["cached"], "ttft": round(r["ttft"] or 0, 2), "peak": round(p.v, 1), "err": r["error"]}); say(L[-1])
    check("lookup: all right", all(x["right"] == 5 for x in L))

def pics(n=30, ctx=200000):
    """A long chat that gets a screenshot each turn, all resent every time, as OpenCode does."""
    if KEY == "glimmerou": n, ctx = 12, 100000
    codes = [f"{random.Random(900 + i).choice('KLMNPRTVX')}{random.Random(i).randrange(100, 999)}" for i in range(n + 6)]
    msgs = [{"role": "user", "content": "Work log, for reference:\n" + filler(ctx, 5) + "\nSay ok."}, {"role": "assistant", "content": "ok"}]
    for i in range(n):
        msgs += [{"role": "user", "content": [{"type": "text", "text": f"Screenshot {i + 1}."}, {"type": "image_url", "image_url": {"url": picture(i, codes[i])}}]}, {"role": "assistant", "content": f"Seen {i + 1}."}]
    L = out["pics"] = []
    for i in range(n, n + 6):
        old = random.Random(i).randrange(n)
        msgs.append({"role": "user", "content": [{"type": "text", "text": f"Screenshot {i + 1}."}, {"type": "image_url", "image_url": {"url": picture(i, codes[i])}},
                                                {"type": "text", "text": f"Which code is on screenshot {i + 1}, and which was on screenshot {old + 1}? Reply with the two codes only."}]})
        base = foot(srv.pid)
        with Peak() as p: r = ask(msgs, reasoning_effort="low")
        L.append({"pics": i + 1, "ttft": round(r["ttft"] or 0, 2), "before": round(base, 1), "peak": round(p.v, 1), "new": codes[i] in r["text"], "old": codes[old] in r["text"], "prompt": r["prompt"], "cached": r["cached"], "err": r["error"][:200]}); say(L[-1])
        msgs.append({"role": "assistant", "content": r["text"] or "-"})
    check("pictures read right", all(x["new"] and x["old"] for x in L))
    return msgs, codes

def both(n=52):
    """What stopped the owner's reply: one long reply being written while another chat with ~50 screenshots takes turns."""
    big = [{"role": "user", "content": "Notes:\n" + filler(900000, 9) + "\n\nIgnore the notes. Write a story of about 3000 words about a mountain village. Plain prose."}]
    ask(big, max_tokens=5, reasoning_effort="low"); res = {}
    t = threading.Thread(target=lambda: res.update(ask(big, max_tokens=5000, reasoning_effort="low", temperature=0.7)))
    with Peak() as p:
        t.start(); time.sleep(8); pics(n, 300000); t.join()
    out["both"] = {"peak": round(p.v, 1), "writer_tokens": res["n"], "writer_prompt": res["prompt"], "writer_err": res["error"][:260], "pics": out.pop("pics")}
    check("both: the long reply was not stopped", not res["error"] and res["n"] > 1000, out["both"]["writer_err"] or res["n"])

srv = None
def stop(*a): raise KeyboardInterrupt
signal.signal(signal.SIGTERM, stop)
lease = MemoryLease("oMLX test", 94.0)
say("waiting for the memory")
if True:
    try:
        if not lease.acquire(): raise SystemExit("no memory")
        say("granted")
        shutil.rmtree(BASE, ignore_errors=True); os.makedirs(BASE)
        for f in ("settings.json", "model_settings.json"): shutil.copy(f"{H}/.omlx/{f}", BASE)
        s = json.load(open(BASE + "/settings.json")); s.get("cache", {}).pop("ssd_cache_dir", None); json.dump(s, open(BASE + "/settings.json", "w"))
        t0 = time.time()
        srv = subprocess.Popen([BIN, "serve", "--base-path", BASE, "--model-dir", f"{H}/.local_ai/omlx-models/{KEY}", "--host", "127.0.0.1", "--port", str(PORT), "--headless",
                                "--max-concurrent-requests", C.get("PARALLEL", "4"), "--paged-ssd-cache-max-size", "200GB", "--paged-ssd-cache-dir", BASE + "/cache", "--memory-guard-gb", C["OMLX_MEMORY_GUARD_GB"]],
                               stdout=open(f"{D}/{VER}-{KEY}.log", "w"), stderr=subprocess.STDOUT)
        while time.time() - t0 < 200:
            if srv.poll() is not None: raise SystemExit("the server ended")
            r = ask([{"role": "user", "content": "Say hi."}], timeout=240, max_tokens=400)
            if r["n"]: break
            time.sleep(1)
        else: raise SystemExit("never ready: " + r["error"])
        out["load_s"] = round(time.time() - t0, 1); out["loaded_gb"] = round(foot(srv.pid), 1); say("loaded", out["load_s"], "s", out["loaded_gb"], "GB")
        for p in PARTS: say("==", p); globals()[p]()
    finally:
        if srv and srv.poll() is None:
            srv.terminate()
            try: srv.wait(30)
            except subprocess.TimeoutExpired: srv.kill(); srv.wait()
        json.dump(out, open(f"{D}/{VER}-{KEY}-{'-'.join(PARTS)}.json", "w"), indent=1); shutil.rmtree(BASE, ignore_errors=True); lease.release(); say("done; server stopped, memory given back")
