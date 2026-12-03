"""Field, order, change, account, and signature rules. The rules read data and return findings only."""
from dataclasses import asdict, dataclass
from datetime import timedelta

from .inputs import ACTIONS

RECORD_ACTIONS = {"create", "modify", "delete", "sign"}
SESSION_TAIL = timedelta(minutes=30)
ACCOUNT_RULES = "ACC001-ACC005"
SIGNATURE_RULES = "SIG001-SIG008"


@dataclass(order=True)
class Finding:
    file: str
    row: int
    rule: str
    severity: str
    message: str

    def text(self):
        return f"{self.file}:{self.row}: {self.rule} {self.severity} {self.message}"

    def as_dict(self):
        return asdict(self)


def skip(rules, option):
    return Finding("-", 0, "SKIP", "INFO", f"{rules} skipped: no {option} file")


def key(item):
    return (item.record_type, item.record_id)


def label(e):
    return f"{e.record_id}.{e.field}" if e.field else e.record_id


def hhmm(ts):
    return ts.strftime("%Y-%m-%dT%H:%M")


def order(events):
    """Return the events with a valid seq, sorted by seq (file order breaks ties)."""
    return sorted((e for e in events if e.n is not None), key=lambda e: (e.n, e.row))


def apply_versions(ordered):
    """Set e.version (record version after the event). Return {record key: [events in seq order]}."""
    current, by_record = {}, {}
    for e in ordered:
        if not e.record_id:
            continue
        k = key(e)
        if e.action == "create":
            current.setdefault(k, 1)
        elif e.action == "modify":
            current[k] = current.get(k, 0) + 1
        e.version = current.get(k, 0)
        by_record.setdefault(k, []).append(e)
    return by_record


def is_trigger(e, profile):
    """True if the event is the change that a required_signatures rule guards (e.g. status -> released)."""
    rule = profile["required_signatures"].get(e.record_type)
    return (rule is not None and e.action == "modify" and e.field == rule["before"]["field"]
            and e.new_value == rule["before"]["new_value"])


def log_rules(fname, events, ordered, profile):
    out = []

    def add(e, rule, sev, msg):
        out.append(Finding(fname, e.row, rule, sev, msg))

    # Per-row rules: LOG001-LOG003, LOG020, LOG021.
    for e in events:
        need = ["seq", "timestamp", "user_id", "action"]
        if e.action in RECORD_ACTIONS:
            need += ["record_type", "record_id"]
        if e.action == "modify":
            need += ["field", "new_value"]
        empty = [c for c in need if not getattr(e, c)]
        if empty:
            add(e, "LOG001", "ERROR", f"empty required cell(s): {', '.join(empty)}")
        if e.seq and e.n is None:
            add(e, "LOG001", "ERROR", f"seq '{e.seq}' is not an integer")
        if e.timestamp and e.ts is None:
            add(e, "LOG002", "ERROR", f"timestamp '{e.timestamp}' is not ISO 8601 with a UTC offset")
        if e.action and e.action not in ACTIONS:
            add(e, "LOG003", "ERROR", f"unknown action '{e.action}'")
        if e.action == "modify" and e.old_value == e.new_value:
            add(e, "LOG020", "WARN", f"modify of {label(e)} does not change the value ('{e.old_value}')")
        if e.action in profile["reason_required"] and not e.reason:
            add(e, "LOG021", "ERROR", f"{e.action} of {label(e)} has no reason")

    # Order rules: LOG010-LOG012.
    tol = profile["clock_tolerance_s"]
    prev = last_timed = None
    first_row = {}
    for e in ordered:
        if prev is not None:
            if e.n == prev.n:
                add(e, "LOG011", "ERROR", f"duplicate seq {e.n} (first at row {first_row[e.n]})")
            elif e.n > prev.n + 1:
                gap = str(prev.n + 1) if e.n == prev.n + 2 else f"{prev.n + 1}-{e.n - 1}"
                add(e, "LOG010", "ERROR", f"seq gap: {gap} missing")
        first_row.setdefault(e.n, e.row)
        prev = e
        if e.ts is None:
            continue
        if last_timed is not None:
            back = (last_timed.ts - e.ts).total_seconds()
            if back > tol:
                add(e, "LOG012", "WARN",
                    f"timestamp is {back / 60:.0f} min earlier than seq {last_timed.n} (clock went back)")
        last_timed = e

    # Record rules: LOG013, LOG014, LOG022.
    state, created_at, deleted_at, last_value = {}, {}, {}, {}
    for e in ordered:
        if not e.record_id:
            continue
        k = key(e)
        st = state.get(k)
        if e.action == "create":
            if st is not None:
                add(e, "LOG013", "ERROR", f"second create of {e.record_id} (first at seq {created_at[k]})")
            else:
                state[k], created_at[k] = "created", e.n
        elif st is None:
            add(e, "LOG013", "ERROR", f"{e.action} of {e.record_id} before its create")
        elif st == "deleted" and e.action != "view":
            add(e, "LOG014", "ERROR", f"{e.action} of {e.record_id} after its delete at seq {deleted_at[k]}")
        if e.action == "delete" and st == "created":
            state[k], deleted_at[k] = "deleted", e.n
        if e.action == "modify" and e.field:
            last = last_value.get((k, e.field))
            if last and last[0] != e.old_value:
                add(e, "LOG022", "WARN", f"{label(e)} old value '{e.old_value}' does not match the last new "
                                         f"value '{last[0]}' at seq {last[1]}; an entry may be missing")
            last_value[(k, e.field)] = (e.new_value, e.n)
    return out


def sessions(events):
    """Return {user: [(start, end, workstation, row)]}. A session runs from login to logout,
    or from any event to 30 min after the last event."""
    per = {}
    timed = [e for e in events if e.ts and e.user_id and e.workstation and e.action != "failed_login"]
    for e in sorted(timed, key=lambda e: e.ts):
        per.setdefault((e.user_id, e.workstation), []).append(e)
    out = {}
    for (user, ws), evs in per.items():
        done, cur = out.setdefault(user, []), None  # cur = [start, end, ws, row, explicit]
        for e in evs:
            if e.action == "login" or cur is None or (not cur[4] and e.ts > cur[1]):
                if e.action == "logout":
                    continue
                if cur:
                    done.append(tuple(cur[:4]))
                cur = [e.ts, e.ts + SESSION_TAIL, ws, e.row, e.action == "login"]
            elif e.action == "logout":
                cur[1] = e.ts
                done.append(tuple(cur[:4]))
                cur = None
            else:
                cur[1] = max(cur[1], e.ts + SESSION_TAIL)
        if cur:
            done.append(tuple(cur[:4]))
    return out


def account_rules(fname, events, users, profile):
    out = []

    def add(e, rule, sev, msg):
        out.append(Finding(fname, e.row, rule, sev, msg))

    for e in events:
        if not e.user_id:
            continue
        u = users.get(e.user_id)
        if u is None:
            add(e, "ACC001", "ERROR", f"user {e.user_id} is not in the user list")
        generic = (u is not None and u.account_type == "generic") or \
            any(p.search(e.user_id) for p in profile["_generic_re"])
        if generic and e.action in RECORD_ACTIONS:
            add(e, "ACC002", "ERROR", f"generic account {e.user_id} does {e.action} on {e.record_id}")
        if u is not None and e.ts is not None:
            d = e.ts.date()
            if u.start and d < u.start:
                add(e, "ACC004", "ERROR", f"{e.user_id} acts on {d}, before active_from {u.start}")
            elif u.end and d > u.end:
                add(e, "ACC004", "ERROR", f"{e.user_id} acts on {d}, after active_to {u.end}")

    limit = timedelta(minutes=profile["session_overlap_min"])
    for user, ss in sessions(events).items():
        ss.sort()
        for i, a in enumerate(ss):
            for b in ss[i + 1:]:
                overlap = min(a[1], b[1]) - b[0]
                if a[2] != b[2] and overlap > limit:
                    out.append(Finding(fname, b[3], "ACC003", "WARN",
                                       f"{user} is on {a[2]} and {b[2]} at the same time for "
                                       f"{overlap.total_seconds() / 60:.0f} min from {hhmm(b[0])}"))

    n, minutes = profile["failed_login_burst"]
    fails = {}
    for e in sorted((e for e in events if e.action == "failed_login" and e.ts), key=lambda e: e.ts):
        fails.setdefault(e.user_id, []).append(e)
    for user, evs in fails.items():
        i = 0
        for j, e in enumerate(evs):
            while e.ts - evs[i].ts > timedelta(minutes=minutes):
                i += 1
            if j - i + 1 >= n:
                add(e, "ACC005", "WARN", f"{j - i + 1} failed logins for {user} within {minutes} min")
                i = j + 1
    return out


def signature_rules(sname, aname, sigs, by_record, profile):
    out = []

    def add(s, rule, sev, msg, fname=sname):
        out.append(Finding(fname, s.row, rule, sev, msg))

    name_of, user_of, meanings_of = {}, {}, {}
    for s in sigs:
        empty = [c for c in ("printed_name", "timestamp", "meaning", "record_version") if not getattr(s, c)]
        if empty:
            add(s, "SIG001", "ERROR", f"signature {s.sig_id} has empty {', '.join(empty)}")
        if s.timestamp and s.ts is None:
            add(s, "SIG001", "ERROR", f"signature {s.sig_id} timestamp '{s.timestamp}' is not ISO 8601 with a UTC offset")
        if s.record_version and s.version is None:
            add(s, "SIG001", "ERROR", f"signature {s.sig_id} record_version '{s.record_version}' is not an integer")
        if s.meaning and s.meaning not in profile["meanings"]:
            add(s, "SIG002", "ERROR", f"meaning '{s.meaning}' is not in the profile meanings")

        name = " ".join(s.printed_name.split())
        if s.user_id and name:
            if s.user_id in name_of and name_of[s.user_id] != name:
                add(s, "SIG007", "ERROR", f"{s.user_id} signs as '{name}' and as '{name_of[s.user_id]}'")
            elif name in user_of and user_of[name] != s.user_id:
                add(s, "SIG007", "ERROR", f"printed name '{name}' is used by {user_of[name]} and {s.user_id}")
            name_of.setdefault(s.user_id, name)
            user_of.setdefault(name, s.user_id)

        seen = meanings_of.setdefault((key(s), s.user_id), set())
        for pair in profile["segregate_meanings"]:
            if s.meaning in pair and s.meaning not in seen and any(m in seen for m in pair if m != s.meaning):
                add(s, "SIG006", "WARN", f"{s.user_id} signs both {' and '.join(pair)} on {s.record_id}")
        seen.add(s.meaning)

        events = by_record.get(key(s), [])
        if s.version is not None:
            top = max((e.version for e in events), default=0)
            if s.version > top:
                add(s, "SIG008", "ERROR", f"{s.record_id} signed at v{s.version}, but the audit trail "
                                          f"shows only up to v{top}")
        if s.ts is None:
            continue
        window = profile["sign_match_s"]
        if not any(e.action == "sign" and e.user_id == s.user_id and e.ts
                   and abs((e.ts - s.ts).total_seconds()) <= window for e in events):
            add(s, "SIG005", "WARN", f"no sign event by {s.user_id} on {s.record_id} within {window} s "
                                     f"of signature {s.sig_id}")
        if s.version is not None:
            for e in events:
                if e.action == "modify" and e.ts and e.ts > s.ts and e.version > s.version \
                        and not is_trigger(e, profile):
                    add(s, "SIG003", "ERROR", f"{s.record_id} signed at v{s.version} ({s.meaning}), "
                                              f"modified to v{e.version} at seq {e.n}")
                    break

    # SIG004: the guarded change needs each required meaning signed on the version before it.
    for k, events in by_record.items():
        for e in events:
            if not is_trigger(e, profile):
                continue
            signed = {s.meaning for s in sigs if key(s) == k and s.version == e.version - 1
                      and (s.ts is None or e.ts is None or s.ts <= e.ts)}
            for m in profile["required_signatures"][e.record_type]["meanings"]:
                if m not in signed:
                    add(e, "SIG004", "ERROR", f"{e.record_id} {e.field} -> {e.new_value} at seq {e.n} "
                                              f"without a {m} signature on v{e.version - 1}", fname=aname)
    return out


def check(audit, sigs=None, users=None, profile=None, log=True):
    """Run every rule whose inputs are present. Return sorted findings."""
    aname, events = audit
    ordered = order(events)
    by_record = apply_versions(ordered)
    findings = log_rules(aname, events, ordered, profile) if log else []
    if users is None:
        findings.append(skip(ACCOUNT_RULES, "--users"))
    else:
        findings += account_rules(aname, events, users[1], profile)
    if sigs is None:
        findings.append(skip(SIGNATURE_RULES, "--signatures"))
    else:
        findings += signature_rules(sigs[0], aname, sigs[1], by_record, profile)
    return sorted(findings)
