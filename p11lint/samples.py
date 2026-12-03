"""Build the synthetic sample exports: one month, fixed seed, one planted case per listed rule.
All names and IDs are fake."""
import csv
import random
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from .inputs import AUDIT_COLUMNS, SIG_COLUMNS, USER_COLUMNS

SEED = 1107
TARGET_EVENTS = 200
DAYS = [d for d in (date(2026, 3, 1) + timedelta(n) for n in range(31)) if d.weekday() < 5]
USERS = [
    ("u.demo02", "Demo User Two", "named", "2025-01-06", ""),
    ("u.demo03", "Demo User Three", "named", "2025-01-06", ""),
    ("u.demo05", "Demo User Five", "named", "2025-03-03", ""),
    ("u.demo07", "Demo User Seven", "named", "2025-05-12", ""),
    ("u.demo08", "Demo User Eight", "named", "2025-09-01", ""),
    ("admin01", "Demo Admin Account", "generic", "2024-06-01", ""),
    ("svc-demo", "Demo Interface Service", "service", "2024-06-01", ""),
    ("u.demo09", "Demo User Nine", "named", "2025-01-06", "2026-02-15"),
]
NAMES = {u[0]: u[1] for u in USERS}
APPROVER, REVIEWER, DEV_AUTHOR = "u.demo02", "u.demo03", "u.demo05"


def workstation(user):
    return "WS-DEMO-" + {"admin01": "ADM", "svc-demo": "SVC"}.get(user, user[-2:])


class Builder:
    def __init__(self, seed):
        self.rng = random.Random(seed)
        self.events, self.sigs = [], []
        self.version, self.values, self.created = {}, {}, {}

    def at(self, day, hh, mm):
        d = DAYS[day]
        tz = timezone(timedelta(hours=-5 if d < date(2026, 3, 8) else -4))  # US Eastern, DST from 03-08
        return datetime(d.year, d.month, d.day, hh, mm, self.rng.randint(0, 59), tzinfo=tz)

    def event(self, ts, user, action, rec="", field="", new="", reason="", old=None, ws=None, **flags):
        if action == "create":
            self.version.setdefault(rec, 1)
            self.created.setdefault(rec, ts)
        elif action == "modify":
            self.version[rec] = self.version.get(rec, 0) + 1
            old = self.values.get((rec, field), "") if old is None else old
            self.values[(rec, field)] = new
        self.events.append({
            "ts": ts, "user_id": user, "workstation": ws or workstation(user), "action": action,
            "record_type": {"BR": "batch_record", "DE": "deviation"}.get(rec[:2], ""), "record_id": rec,
            "field": field, "old_value": old or "", "new_value": new, "reason": reason, "flags": flags})

    def sign(self, ts, user, rec, meaning, name=None, audit=True):
        if audit:
            self.event(ts, user, "sign", rec)
        self.sigs.append({
            "ts": ts + timedelta(seconds=self.rng.randint(1, 20)), "user_id": user,
            "printed_name": NAMES[user] if name is None else name, "meaning": meaning,
            "record_type": "batch_record" if rec.startswith("BR") else "deviation",
            "record_id": rec, "record_version": self.version[rec]})


def batch(b, i):
    """One batch record: create, data entry, signatures, release. Plants for records 2-8."""
    rec, s, r = f"BR-DEMO-{i:04d}", (i - 1) * 2, b.rng
    op = "u.demo07" if i % 2 else "u.demo08"
    w1 = round(r.uniform(10.0, 10.6), 1)
    b.event(b.at(s, 8, r.randint(5, 20)), op, "create", rec)
    b.event(b.at(s, 8, r.randint(35, 50)), op, "modify", rec, "fill_weight", f"{w1:.1f}", "initial entry")
    b.event(b.at(s, 10, r.randint(10, 40)), op, "modify", rec, "fill_weight", f"{w1 + 0.2:.1f}",
            "" if i == 3 else "scale recalibrated",                       # LOG021
            old=f"{w1 - 0.2:.1f}" if i == 6 else None)                    # LOG022
    if i == 7:                                                            # SIG003
        b.sign(b.at(s, 11, r.randint(0, 30)), APPROVER, rec, "approval")
        b.event(b.at(16, 9, r.randint(0, 30)), op, "modify", rec, "lot_number", f"LOT-DEMO-{700 + i}",
                "late entry")
        return
    if i == 2:                                                            # ACC002
        b.event(b.at(s + 1, 8, r.randint(20, 40)), "admin01", "modify", rec, "mix_temp", "21.5",
                "value corrected on request")
    b.event(b.at(s + 1, 9, r.randint(0, 20)), op, "modify", rec, "lot_number", f"LOT-DEMO-{700 + i}",
            "initial entry")
    if i == 5:                                                            # LOG020
        b.event(b.at(s + 1, 9, r.randint(30, 50)), op, "modify", rec, "lot_number", f"LOT-DEMO-{700 + i}",
                "re-entered after screen timeout")
    b.event(b.at(s + 1, 11, r.randint(0, 10)), op, "modify", rec, "status", "in_review", "batch complete")
    b.sign(b.at(s + 1, 11, r.randint(15, 30)), op, rec, "authorship")
    if i != 4:                                                            # SIG004
        b.sign(b.at(s + 2, 10, r.randint(0, 30)), REVIEWER, rec, "review")
    b.sign(b.at(s + 2, 14, r.randint(0, 20)), APPROVER, rec, "approval",
           name="D. User Two" if i == 8 else None)                        # SIG007
    b.event(b.at(s + 2, 14, r.randint(30, 50)), APPROVER, "modify", rec, "status", "released", "QA release")


def deviation(b, j):
    """One deviation: create, text, impact, signatures. Plants for deviations 1-4."""
    rec, s, r, a = f"DEV-DEMO-{j:04d}", 1 + (j - 1) * 4, b.rng, DEV_AUTHOR
    b.event(b.at(s, 13, r.randint(0, 20)), a, "create", rec)
    b.event(b.at(s, 13, r.randint(30, 50)), a, "modify", rec, "description", f"Demo deviation text {j}",
            "initial entry")
    if j == 4:                                                            # LOG014
        b.event(b.at(s + 1, 9, r.randint(0, 20)), a, "delete", rec, reason="created in error")
        b.event(b.at(s + 1, 11, r.randint(0, 20)), a, "modify", rec, "impact", "low", "impact assessment")
        return
    b.event(b.at(s + 1, 10, r.randint(0, 15)), a, "modify", rec, "impact", r.choice(["low", "medium"]),
            "impact assessment")
    b.sign(b.at(s + 1, 10, r.randint(30, 45)), a, rec, "authorship")
    b.sign(b.at(s + 2, 15, r.randint(0, 15)), a if j == 1 else APPROVER, rec, "approval")   # SIG006
    if j >= 2:
        b.sign(b.at(s + 2, 15, r.randint(30, 45)), REVIEWER, rec, "responsibility",
               audit=(j != 2))                                                               # SIG005
    if j == 3:
        b.sign(b.at(s + 2, 16, r.randint(0, 20)), REVIEWER, rec, "review", name="")          # SIG001


def build(seed=SEED):
    """Return (audit rows, signature rows, user rows) as lists of dicts."""
    b = Builder(seed)
    for i in range(1, 9):
        batch(b, i)
    for j in range(1, 5):
        deviation(b, j)

    # Login before and logout after each user's work on each day.
    days = {}
    for e in b.events:
        days.setdefault((e["user_id"], e["ts"].date()), []).append(e["ts"])
    for (user, _), times in sorted(days.items()):
        b.event(min(times) - timedelta(minutes=b.rng.randint(2, 9)), user, "login")
        b.event(max(times) + timedelta(minutes=b.rng.randint(3, 12)), user, "logout")

    # Single planted events.
    b.event(b.at(2, 9, 0), "u.demo08", "view", "BR-DEMO-0001", ws="WS-DEMO-02")   # ACC003
    b.event(b.at(4, 11, 5), "u.demo99", "view", "BR-DEMO-0001")                    # ACC001
    b.event(b.at(6, 10, 12), "u.demo09", "view", "BR-DEMO-0002")                   # ACC004
    for m in range(5):                                                             # ACC005
        b.event(b.at(7, 7, 40 + m), DEV_AUTHOR, "failed_login")
    b.event(b.at(8, 15, 40), REVIEWER, "view", "DEV-DEMO-0003")                    # LOG013
    b.event(b.at(11, 12, 0), "svc-demo", "view", "BR-DEMO-0003", dup_seq=True)     # LOG011
    b.event(b.at(17, 11, 0), REVIEWER, "view", "BR-DEMO-0001", clock_back=True)    # LOG012

    # Interface reads fill the trail up to the target size.
    while len(b.events) < TARGET_EVENTS:
        ts = b.at(b.rng.randrange(len(DAYS)), b.rng.randint(7, 17), b.rng.randint(0, 59))
        recs = sorted(r for r, t in b.created.items() if t < ts - timedelta(minutes=1))
        if recs:
            b.event(ts, "svc-demo", "view", b.rng.choice(recs))

    # Number the events in time order: skip 1100-1102 (LOG010), repeat one seq (LOG011),
    # and set one clock 10 min back (LOG012).
    events = sorted(b.events, key=lambda e: e["ts"])
    seq = 1000
    for k, e in enumerate(events):
        if not e["flags"].get("dup_seq"):
            seq = 1103 if seq + 1 == 1100 else seq + 1
        e["seq"] = seq
        if e["flags"].get("clock_back"):
            e["ts"] = events[k - 1]["ts"] - timedelta(minutes=10)
        e["timestamp"] = e["ts"].isoformat()
    sigs = sorted(b.sigs, key=lambda s: s["ts"])
    for n, s in enumerate(sigs, start=1):
        s["sig_id"], s["timestamp"] = f"SIG-DEMO-{n:03d}", s["ts"].isoformat()
    users = [dict(zip(USER_COLUMNS, u)) for u in USERS]
    return events, sigs, users


def write(out_dir, seed=SEED):
    """Write audit.csv, signatures.csv, and users.csv to out_dir. Return the paths."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = []
    for name, columns, rows in zip(("audit.csv", "signatures.csv", "users.csv"),
                                   (AUDIT_COLUMNS, SIG_COLUMNS, USER_COLUMNS), build(seed)):
        path = out / name
        with open(path, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f, lineterminator="\n")
            w.writerow(columns)
            w.writerows([row[c] for c in columns] for row in rows)
        paths.append(path)
    return paths
