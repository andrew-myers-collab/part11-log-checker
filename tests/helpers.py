"""Build small CSV inputs in a temp folder and run p11lint on them."""
import csv
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from p11lint.cli import main
from p11lint.inputs import AUDIT_COLUMNS, SIG_COLUMNS, USER_COLUMNS, load_audit, load_profile, \
    load_signatures, load_users
from p11lint.rules import check

T0 = "2026-03-02T08:{:02d}:00-05:00"


def ev(seq, minute, user="u.demo01", action="view", rec="", field="", old="", new="", reason="r",
       ws="WS-DEMO-01", ts=None):
    rtype = "deviation" if rec.startswith("DEV") else ("batch_record" if rec else "")
    return dict(seq=seq, timestamp=ts or T0.format(minute), user_id=user, workstation=ws, action=action,
                record_type=rtype, record_id=rec, field=field, old_value=old, new_value=new, reason=reason)


def sig(sig_id, minute, user="u.demo01", name="Demo User One", meaning="review", rec="BR-DEMO-0001",
        version=1, ts=None):
    rtype = "deviation" if rec.startswith("DEV") else "batch_record"
    return dict(sig_id=sig_id, timestamp=ts or T0.format(minute), user_id=user, printed_name=name,
                meaning=meaning, record_type=rtype, record_id=rec, record_version=version)


def user(uid, name="Demo User", kind="named", start="2025-01-01", end=""):
    return dict(user_id=uid, display_name=name, account_type=kind, active_from=start, active_to=end)


def base_trail():
    """A clean record: create, one change, sign event. Version 2 at the end."""
    return [ev(1, 0, action="create", rec="BR-DEMO-0001"),
            ev(2, 1, action="modify", rec="BR-DEMO-0001", field="fill_weight", old="", new="10.2"),
            ev(3, 2, action="sign", rec="BR-DEMO-0001")]


class Case(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def write(self, name, columns, rows, bom=False):
        path = self.dir / name
        with open(path, "w", newline="", encoding="utf-8-sig" if bom else "utf-8") as f:
            w = csv.DictWriter(f, fieldnames=columns, lineterminator="\n")
            w.writeheader()
            w.writerows(rows)
        return path

    def run_rules(self, audit, sigs=None, users=None, profile=None):
        """Return the findings for the rows, as (rule, row) pairs, SKIP lines left out."""
        a = load_audit(self.write("audit.csv", AUDIT_COLUMNS, audit))
        s = load_signatures(self.write("signatures.csv", SIG_COLUMNS, sigs)) if sigs is not None else None
        u = load_users(self.write("users.csv", USER_COLUMNS, users)) if users is not None else None
        found = check(a, s, u, profile or load_profile())
        return [(f.rule, f.row) for f in found if f.rule != "SKIP"]

    def rules(self, *args, **kw):
        return [r for r, _ in self.run_rules(*args, **kw)]

    def cli(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stderr(err):
            try:
                code = main([str(a) for a in argv], out=out)
            except SystemExit as e:
                code = e.code
        return code, out.getvalue(), err.getvalue()

    def cli_json(self, *argv):
        code, out, _ = self.cli("--format", "json", *argv)
        return code, json.loads(out)
