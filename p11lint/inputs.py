"""Read the CSV exports and the JSON profile. Inputs are files only; nothing is written back."""
import csv
import json
import re
from datetime import date, datetime
from pathlib import Path
from types import SimpleNamespace

AUDIT_COLUMNS = ["seq", "timestamp", "user_id", "workstation", "action", "record_type",
                 "record_id", "field", "old_value", "new_value", "reason"]
SIG_COLUMNS = ["sig_id", "timestamp", "user_id", "printed_name", "meaning", "record_type",
               "record_id", "record_version"]
USER_COLUMNS = ["user_id", "display_name", "account_type", "active_from", "active_to"]
ACTIONS = ["create", "modify", "delete", "sign", "login", "logout", "failed_login", "view"]

DEFAULT_PROFILE = {
    "reason_required": ["modify", "delete"],
    "meanings": ["authorship", "review", "approval", "responsibility"],
    "required_signatures": {"batch_record": {"before": {"field": "status", "new_value": "released"},
                                             "meanings": ["review", "approval"]}},
    "segregate_meanings": [["authorship", "approval"]],
    "generic_patterns": ["^admin", "^test", "^user\\d*$", "^shared", "^qa$"],
    "clock_tolerance_s": 120,
    "sign_match_s": 60,
    "failed_login_burst": [5, 10],
    "session_overlap_min": 5,
}


class UsageError(Exception):
    """Bad command line, file, column, or profile. The CLI exits with code 2."""


def parse_ts(text):
    """Return an aware datetime, or None if the text is not ISO 8601 with a UTC offset."""
    try:
        ts = datetime.fromisoformat(text)
    except ValueError:
        return None
    return ts if ts.tzinfo is not None else None


def parse_int(text):
    try:
        return int(text)
    except ValueError:
        return None


def read_csv(path, columns):
    """Return (file name, rows). Each row is a namespace with the columns and a 1-based `row`."""
    path = Path(path)
    try:
        with open(path, newline="", encoding="utf-8-sig") as f:
            reader = csv.DictReader(f)
            header = [h.strip() for h in (reader.fieldnames or [])]
            missing = [c for c in columns if c not in header]
            if missing:
                raise UsageError(f"{path}: missing column(s): {', '.join(missing)}")
            reader.fieldnames = header
            rows = [SimpleNamespace(row=i, **{c: (r.get(c) or "").strip() for c in columns})
                    for i, r in enumerate(reader, start=1)]
    except (OSError, UnicodeDecodeError, csv.Error) as e:
        raise UsageError(f"{path}: cannot read: {e}") from None
    return path.name, rows


def load_audit(path):
    name, rows = read_csv(path, AUDIT_COLUMNS)
    for e in rows:
        e.n = parse_int(e.seq)
        e.ts = parse_ts(e.timestamp) if e.timestamp else None
        e.version = 0
    return name, rows


def load_signatures(path):
    name, rows = read_csv(path, SIG_COLUMNS)
    for s in rows:
        s.ts = parse_ts(s.timestamp) if s.timestamp else None
        s.version = parse_int(s.record_version)
    return name, rows


def _date(text, where):
    if not text:
        return None
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise UsageError(f"{where}: '{text}' is not a date (YYYY-MM-DD)") from None


def load_users(path):
    """Return (file name, {user_id: user})."""
    name, rows = read_csv(path, USER_COLUMNS)
    users = {}
    for u in rows:
        u.start = _date(u.active_from, f"{name}:{u.row}")
        u.end = _date(u.active_to, f"{name}:{u.row}")
        users[u.user_id] = u
    return name, users


def load_profile(path=None):
    """Return the default profile, with the keys from `path` on top. Bad keys or values raise UsageError."""
    profile = json.loads(json.dumps(DEFAULT_PROFILE))
    if path:
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        except (OSError, ValueError) as e:
            raise UsageError(f"{path}: cannot read profile: {e}") from None
        if not isinstance(data, dict):
            raise UsageError(f"{path}: profile must be a JSON object")
        unknown = sorted(set(data) - set(DEFAULT_PROFILE))
        if unknown:
            raise UsageError(f"{path}: unknown profile key(s): {', '.join(unknown)}")
        for key, value in data.items():
            if type(value) is not type(DEFAULT_PROFILE[key]):
                raise UsageError(f"{path}: profile key '{key}' has the wrong type")
        profile.update(data)
    burst = profile["failed_login_burst"]
    if len(burst) != 2 or not all(isinstance(x, int) and x > 0 for x in burst):
        raise UsageError("profile: failed_login_burst must be two positive integers [n, minutes]")
    for rule in profile["required_signatures"].values():
        if not isinstance(rule, dict) or "field" not in rule.get("before", {}) \
                or "new_value" not in rule.get("before", {}) or not isinstance(rule.get("meanings"), list):
            raise UsageError("profile: each required_signatures entry needs before.field, "
                             "before.new_value, and meanings")
    try:
        profile["_generic_re"] = [re.compile(p) for p in profile["generic_patterns"]]
    except (re.error, TypeError) as e:
        raise UsageError(f"profile: bad generic_patterns regex: {e}") from None
    return profile
