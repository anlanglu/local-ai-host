"""Apple Health for an agent task (owner, 2026-12-29: "I gave the app proper health kit support so it can read and
write health data seamlessly", instead of a file to import).

Apple Health lives on the person's iPhone, which the host can't reach. So, as with schedules, whoever starts the task
(the app, the chat page, the home base) sends what the agent may see (`health`: the last days' numbers and what was
logged through it), and the agent's health tools only record what to log. The task's result carries that ("health"); the
caller hands it to the person's iPhone, which writes it to Apple Health by itself.

One thing logged is known by its day and its name ("2026-12-28", "Lunch"): logging it again replaces it. The same rule
holds in the home base (health_log_*) and in the app (HealthLog.swift), so a request sent twice changes nothing.

Nothing is kept here: the numbers are in the task's memory while it runs, and in its sealed result.
"""
import datetime as dt
import math
import re
import time

# what can be logged: the argument's name -> (label, unit, most in one entry). Keep the names the same in
# local-ai-assist.py (HEALTH_AMOUNTS) and HealthLog.swift (Amount).
AMOUNTS = {
    "calories": ("calories", "kcal", 20000), "protein_g": ("protein", "g", 2000), "carbs_g": ("carbs", "g", 3000),
    "fat_g": ("fat", "g", 2000), "saturated_fat_g": ("saturated fat", "g", 1000), "fiber_g": ("fiber", "g", 500),
    "sugar_g": ("sugar", "g", 2000), "sodium_mg": ("sodium", "mg", 50000), "caffeine_mg": ("caffeine", "mg", 5000),
    "water_ml": ("water", "ml", 20000)}
TOTAL = "Day total"
WEIGHT = "Weight"
MAX_ENTRIES = 60                # in one call
MAX_OPS = 200                   # in one task
MAX_DAYS, MAX_SEEN = 62, 500    # what a caller may send along
# a day's numbers as the caller names them -> (label, unit); others are shown under their own name
SHOWN = {
    "steps": ("steps", ""), "active_kcal": ("active energy", "kcal"), "eaten_kcal": ("eaten", "kcal"), "weight_kg": ("weight", "kg"),
    "exercise_min": ("exercise", "min"), "distance_km": ("walked or run", "km"), "sleep_h": ("asleep", "h"),
    "resting_bpm": ("resting heart rate", "bpm"), "hrv_ms": ("heart rate variability", "ms"), "vo2max": ("VO2 max", ""),
    "body_fat_pct": ("body fat", "%"), **{k: (v[0], v[1]) for k, v in AMOUNTS.items() if k != "calories"}}

RULES = """
## Apple Health

The person's iPhone keeps their Apple Health data, and you can use it through the `health` tools. Today is {today} for
them.
- health_read: their numbers day by day ({span}), and what was logged through you. Use it whenever a question is about
  their steps, weight, sleep, workouts or food, instead of asking them.
{write}
{have}
"""
WRITE_RULES = """- health_log puts what they ate or drank into Apple Health; health_weight a weight; health_remove takes one out again.
- When they tell you what they ate or drank, or correct it, log it with health_log in the same reply, without asking,
  as well as in any food log you keep in your folder, with the same amounts. Only what they really had: never a plan, a
  target, a suggestion or a recipe.
- An entry is known by its day and its name. Logging the same day and name again replaces it, so to correct a meal log
  it again whole. Two snacks on one day need two names (Snack, Snack 2).
- A day has either its meals or one "{total}", never both: they would count twice. For past days from a log, one
  "{total}" each, up to {max} days in one call.
- Leave out an amount you don't know; never put 0 or a made-up number for it. An estimate from what they described is
  fine when you say it is one.
- A past day that has food from another app is not added to by itself ("not added" in health_read): it would count twice.
  Tell them. When they say your log is the right one, log it again with override=true: the day then adds up to your
  amounts. Never use override unless they asked for it.
- Never make a file for Apple Health to import: these tools are the way.
- What you log is shown under your reply, with Undo, and their iPhone adds it to Apple Health by itself, mostly within
  a minute, else when it is next unlocked. So say in a few words what you logged, and don't say it is in Apple Health
  yet unless health_read says so."""
NO_WRITE_RULES = """- You can't add anything to Apple Health in this chat: no iPhone of theirs has allowed it. If they want that, tell them to
  open the Local AI app on their iPhone, then Settings, then Health, and allow it. Never say something was logged there."""

_DATE = {"type": "string", "description": "the day it belongs to, YYYY-MM-DD, in the person's time zone"}
_NAME = {"type": "string", "description": 'Breakfast, Lunch, Dinner, Snack, Snack 2, Water …, or "Day total" for a whole day'}
_TIME = {"type": "string", "description": "when, HH:MM (24 hours); leave out if not known"}
TOOLS = [
    {"name": "health_log",
     "description": "Log what the person ate or drank to their Apple Health: one entry per meal, or one \"Day total\" per "
                    "day. The same day and name again replaces the earlier entry.",
     "inputSchema": {"type": "object", "required": ["entries"], "properties": {"entries": {
         "type": "array", "minItems": 1, "maxItems": MAX_ENTRIES, "items": {
             "type": "object", "required": ["date", "name"], "properties": dict(
                 {"date": _DATE, "name": _NAME, "time": _TIME,
                  "what": {"type": "string", "description": "what it was, in a few words"}},
                 **{k: {"type": "number", "description": "%s, in %s" % v[:2]} for k, v in AMOUNTS.items()})}},
         "override": {"type": "boolean", "description": "only when the person said their log here is right and another app's "
                      "food on those days shouldn't count: the days then add up to these amounts"}}}},
    {"name": "health_weight",
     "description": "Log a weight the person tells you to their Apple Health (kg or lb). One per day: a later one replaces it.",
     "inputSchema": {"type": "object", "required": ["date"], "properties": {
         "date": _DATE, "time": _TIME, "kg": {"type": "number"}, "lb": {"type": "number"}}}},
    {"name": "health_remove",
     "description": "Take something logged through you out of the person's Apple Health again, by its day and name.",
     "inputSchema": {"type": "object", "required": ["date", "name"], "properties": {
         "date": _DATE, "name": {"type": "string", "description": 'the entry\'s name, e.g. Lunch, "Day total" or Weight'}}}},
    {"name": "health_read",
     "description": "The person's Apple Health numbers day by day (steps, energy, food, weight, sleep, heart, workouts), and "
                    "what was logged through you with whether it has arrived there.",
     "inputSchema": {"type": "object", "properties": {
         "from": {"type": "string", "description": "first day, YYYY-MM-DD (default: a week ago)"},
         "to": {"type": "string", "description": "last day, YYYY-MM-DD (default: today)"}}}},
]


class Bad(ValueError):
    """What is wrong with an argument, for the model."""


def _line(v, n: int) -> str:
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(v or "")).strip()[:n]


def day(v) -> str:
    """A real calendar date, or ""."""
    s = str(v or "").strip()
    try:
        return s if re.fullmatch(r"\d{4}-\d{2}-\d{2}", s) and dt.date.fromisoformat(s) else ""
    except ValueError:
        return ""


def number(v):
    """A finite number, or None (a model may send "640")."""
    if isinstance(v, str):
        try:
            v = float(v.replace(",", "").strip())
        except ValueError:
            return None
    if isinstance(v, bool) or not isinstance(v, (int, float)) or not math.isfinite(v):
        return None
    return v


def show(v) -> str:
    return ("%.1f" % v).rstrip("0").rstrip(".")


def key_of(date: str, name: str) -> str:
    return date + "|" + re.sub(r"\s+", " ", name).strip().lower()


def conf(v):
    """The caller's `health`, cleaned, or None."""
    if not isinstance(v, dict):
        return None
    days = []
    for x in (v.get("days") or [] if isinstance(v.get("days"), list) else [])[-MAX_DAYS:]:
        if not isinstance(x, dict) or not day(x.get("date")):
            continue
        nums = {k: number(n) for k, n in list(x.items())[:60] if isinstance(k, str) and re.fullmatch(r"[a-z][a-z0-9_]{1,23}", k)
                and k not in ("date", "at", "workouts") and not isinstance(n, str)}
        days.append({"date": day(x["date"]), "nums": {k: n for k, n in nums.items() if n is not None},
                     "workouts": [_line(w, 80) for w in (x.get("workouts") if isinstance(x.get("workouts"), list) else [])[:12]]})
    seen = {}
    for x in (v.get("entries") or [] if isinstance(v.get("entries"), list) else [])[-MAX_SEEN:]:
        if isinstance(x, dict) and day(x.get("date")) and _line(x.get("name"), 40):
            vals = x.get("values") if isinstance(x.get("values"), dict) else {}
            seen[key_of(x["date"], _line(x["name"], 40))] = {
                "date": day(x["date"]), "name": _line(x["name"], 40), "time": _line(x.get("time"), 5), "what": _line(x.get("what"), 120),
                "kg": number(x.get("kg")), "state": _line(x.get("state"), 10), "why": _line(x.get("why"), 200),
                "values": {k: number(vals[k]) for k in AMOUNTS if number(vals.get(k)) is not None}}
    return {"today": day(v.get("today")) or dt.date.today().isoformat(), "write": bool(v.get("write")),
            "days": sorted(days, key=lambda d: d["date"]), "seen": seen}


def amounts(e: dict) -> str:
    if e.get("kg"):
        return show(e["kg"]) + " kg"
    return ", ".join("%s %s%s" % (show(e["values"][k]), AMOUNTS[k][1], "" if k == "calories" else " " + AMOUNTS[k][0])
                     for k in AMOUNTS if k in e["values"])


STATES = {"done": "in Apple Health", "waiting": "waiting for the iPhone", "held": "not added", "failed": "not added"}


def entry_line(e: dict) -> str:
    state = STATES.get(e.get("state") or "", "")
    if state and e.get("why"):
        state += ": " + e["why"]
    return "%s %s%s: %s%s" % (e["date"], e["name"], " " + e["time"] if e.get("time") else "", amounts(e),
                              " (%s)" % state if state else "")


def rules(c: dict) -> str:
    back = (dt.date.fromisoformat(c["today"]) - dt.timedelta(days=1)).isoformat()
    near = [entry_line(e) for e in sorted(c["seen"].values(), key=lambda e: (e["date"], e["time"])) if e["date"] >= back]
    have = "- Logged through you since yesterday: " + ("; ".join(near[-30:]) or "nothing yet") + "."
    span = "%s to %s" % (c["days"][0]["date"], c["days"][-1]["date"]) if c["days"] else "none have reached you yet"
    return RULES.format(today=c["today"], span=span, have=have if c["write"] or near else "",
                        write=WRITE_RULES.format(total=TOTAL, max=MAX_ENTRIES) if c["write"] else NO_WRITE_RULES).rstrip() + "\n"


def _known(t) -> dict:
    """What is logged as far as this task knows: before it, then changed by it."""
    out = dict(t.health["seen"])
    for o in t.health_ops:
        k = key_of(o["date"], o["name"])
        if o["op"] == "remove":
            out.pop(k, None)
        else:
            out[k] = o
    return out


def _when(t, a: dict) -> tuple:
    date = day(a.get("date"))
    if not date:
        raise Bad("the date must be YYYY-MM-DD")
    if date > t.health["today"]:
        raise Bad("%s has not happened yet (today is %s)" % (date, t.health["today"]))
    if date < (dt.date.fromisoformat(t.health["today"]) - dt.timedelta(days=3660)).isoformat():
        raise Bad("%s is too long ago" % date)
    at = _line(a.get("time"), 8)
    if at:
        m = re.fullmatch(r"(\d{1,2}):(\d{2})(?::\d{2})?", at)
        if not m or int(m.group(1)) > 23 or int(m.group(2)) > 59:
            raise Bad("time must be HH:MM, or left out")
        at = "%02d:%s" % (int(m.group(1)), m.group(2))
    return date, at


def _entry(t, a) -> dict:
    if not isinstance(a, dict):
        raise Bad("each entry is an object with date, name and amounts")
    date, at = _when(t, a)
    name = re.sub(r"\s+", " ", _line(a.get("name") or a.get("meal"), 40))
    if not name:
        raise Bad("each entry needs a name, e.g. Lunch")
    if name.lower() == WEIGHT.lower():
        raise Bad("use health_weight for a weight")
    if name.lower() in ("day total", "total", "daily total", "whole day"):
        name = TOTAL
    values = {}
    for k, (label, unit, most) in AMOUNTS.items():
        if a.get(k) is None or a.get(k) == "":
            continue
        n = number(a[k])
        if n is None or n < 0 or n > most:
            raise Bad("%s must be a number from 0 to %d (%s)" % (k, most, unit))
        values[k] = round(float(n), 1)
    if not any(values.values()):
        raise Bad("no amounts: give at least one, e.g. calories")
    return {"op": "log", "date": date, "name": name, "time": at, "what": _line(a.get("what"), 120), "values": values}


def _record(t, op: dict) -> None:
    """Adds it to what the result carries. `at` (ms) says which of two is the later, everywhere."""
    k = key_of(op["date"], op["name"])
    op["at"] = max(int(time.time() * 1000), max((o["at"] for o in t.health_ops), default=0) + 1)
    t.health_ops[:] = [o for o in t.health_ops if key_of(o["date"], o["name"]) != k] + [op]


def _log(t, entries, override=False) -> str:
    if not isinstance(entries, list) or not entries:
        raise Bad("entries must be a list with at least one entry")
    if len(entries) > MAX_ENTRIES:
        raise Bad("at most %d entries in one call: send the rest in another" % MAX_ENTRIES)
    said, bad = [], []
    for a in entries:
        try:
            e = _entry(t, a)
            known = _known(t)
            old = known.get(key_of(e["date"], e["name"]))
            same_day = [x for x in known.values() if x["date"] == e["date"] and x["name"] not in (WEIGHT, e["name"])
                        and "calories" in x["values"]]
            total = next((x for x in same_day if x["name"] == TOTAL), None)
            if e["name"] != TOTAL and total and "calories" in e["values"]:
                raise Bad('that day already has a "%s" (%s), which a meal would count on top of. Log the new "%s" instead, '
                          "or take it out first with health_remove" % (TOTAL, amounts(total), TOTAL))
            if len(t.health_ops) + 1 + (len(same_day) if e["name"] == TOTAL else 0) > MAX_OPS:
                raise Bad("at most %d changes in one reply" % MAX_OPS)
            gone = ""
            if e["name"] == TOTAL and same_day:
                for x in same_day:
                    _record(t, {"op": "remove", "date": x["date"], "name": x["name"]})
                gone = ", in place of that day's " + ", ".join(x["name"] for x in same_day)
            if override:
                e["over"] = "override"
            _record(t, e)
            said.append("%s %s: %s%s%s" % (e["date"], e["name"], amounts(e),
                                           " (was %s)" % amounts(old) if old and amounts(old) != amounts(e) else
                                           " (as it was)" if old else "", gone))
        except Bad as why:
            who = "%s %s" % (_line(a.get("date"), 12), _line(a.get("name"), 40)) if isinstance(a, dict) else ""
            bad.append("%s: %s" % (who.strip() or "an entry", why))
    text = ("Logged: " + "; ".join(said) + ". Their iPhone adds it to Apple Health" + (
        ", less what another app already has there, so each day comes to these amounts." if override else ".") if said else "")
    if bad:
        text += (" " if text else "") + "NOT logged: " + "; ".join(bad) + "."
    if not said:
        raise Bad(text)
    return text


def _read(t, a: dict) -> str:
    c = t.health
    today = dt.date.fromisoformat(c["today"])
    first, last = (day(a.get(k)) if a.get(k) else d for k, d in (
        ("from", (today - dt.timedelta(days=6)).isoformat()), ("to", c["today"])))
    if not first or not last:
        raise Bad("from and to must be YYYY-MM-DD")
    if first > last:
        first, last = last, first
    lines = []
    for d in c["days"]:
        if first <= d["date"] <= last:
            bits = ["%s %s%s" % (SHOWN.get(k, (k, ""))[0], show(n), SHOWN[k][1] and " " + SHOWN[k][1] if k in SHOWN else "")
                    for k, n in sorted(d["nums"].items(), key=lambda kv: list(SHOWN).index(kv[0]) if kv[0] in SHOWN else 99)]
            if d["workouts"]:
                bits.append("workouts: " + ", ".join(d["workouts"]))
            lines.append("%s%s: %s" % (d["date"], " (so far)" if d["date"] == c["today"] else "", "; ".join(bits) or "nothing recorded"))
    known = sorted((e for e in _known(t).values() if first <= e["date"] <= last), key=lambda e: (e["date"], e.get("time") or ""))
    out = "From Apple Health, %s to %s:\n%s" % (first, last, "\n".join(lines) or "no days in this range have reached you.")
    if c["days"] and first < c["days"][0]["date"]:
        out += ("\nEarlier than %s isn't here. For older days the person can pick a range in the app: the + menu, then Health."
                % c["days"][0]["date"])
    out += "\n\nLogged through you (part of the food above once it has arrived):\n" + (
        "\n".join(entry_line(dict(e, state=e.get("state") or "waiting")) for e in known) or "nothing")
    return out


def call(t, name: str, args) -> tuple:
    """One health tool call: (text for the model, is_error). What to change goes into t.health_ops."""
    args = args if isinstance(args, dict) else {}
    with t.lock:
        try:
            if name == "health_read":
                return _read(t, args), False
            if name not in ("health_log", "health_weight", "health_remove"):
                return "Unknown tool %r." % name, True
            if not t.health["write"]:
                raise Bad("no iPhone of theirs has allowed Local AI to write to Apple Health. They can allow it in the Local AI "
                          "app on their iPhone, under Settings, then Health")
            if name == "health_log":
                return _log(t, args.get("entries"), args.get("override") in (True, "true")), False
            if name == "health_weight":
                date, at = _when(t, args)
                kg, lb = number(args.get("kg")), number(args.get("lb"))
                kg = kg if kg is not None else lb * 0.45359237 if lb is not None else None
                if kg is None or not 2 <= kg <= 500:
                    raise Bad("give the weight as kg or lb")
                _record(t, {"op": "log", "date": date, "name": WEIGHT, "time": at, "what": "", "values": {}, "kg": round(kg, 2)})
                return "Logged: %s weight %s kg. Their iPhone adds it to Apple Health." % (date, show(kg)), False
            date, name = day(args.get("date")), _line(args.get("name") or args.get("meal"), 40)
            old = _known(t).get(key_of(date, name)) if date else None
            if not old:
                there = [e["name"] for e in _known(t).values() if e["date"] == date]
                raise Bad("nothing called %s was logged through you on %s%s. What other apps or devices put into Apple Health "
                          "can only be removed there" % (name or "that", date or "that day",
                                                         " (there is: %s)" % ", ".join(there) if there else ""))
            _record(t, {"op": "remove", "date": date, "name": old["name"]})
            return "Taken out: %s %s (%s). Their iPhone removes it from Apple Health." % (date, old["name"], amounts(old)), False
        except Bad as why:
            text = str(why)
            return text if text.startswith("NOT logged") else "Not done: " + text + ".", True
