"""Command line: check, history, accounts, sample-data, demo."""
import argparse
import csv
import json
import sys
import tempfile
from pathlib import Path

from . import samples
from .inputs import ACTIONS, UsageError, load_audit, load_profile, load_signatures, load_users
from .rules import ACCOUNT_RULES, account_rules, apply_versions, check, hhmm, order


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--format", choices=["text", "json", "csv"], default=argparse.SUPPRESS)
    common.add_argument("--profile", metavar="FILE", default=argparse.SUPPRESS)

    p = argparse.ArgumentParser(prog="p11lint", parents=[common],
                                description="Lint audit trail and e-signature CSV exports. No compliance claim.")
    sub = p.add_subparsers(dest="command", required=True)

    c = sub.add_parser("check", parents=[common], help="run all rules whose inputs are present")
    c.add_argument("--audit", required=True)
    c.add_argument("--signatures")
    c.add_argument("--users")

    h = sub.add_parser("history", parents=[common], help="events and signatures of one record")
    h.add_argument("--audit", required=True)
    h.add_argument("--signatures")
    h.add_argument("--record", required=True)

    a = sub.add_parser("accounts", parents=[common], help="account rules and action counts per account")
    a.add_argument("--audit", required=True)
    a.add_argument("--users", required=True)

    s = sub.add_parser("sample-data", parents=[common], help="write the synthetic sample exports")
    s.add_argument("--out", required=True)

    sub.add_parser("demo", parents=[common], help="check the samples, then show one record history")
    return p


def summary(findings):
    count = {sev: sum(f.severity == sev for f in findings) for sev in ("ERROR", "WARN", "INFO")}
    return {"errors": count["ERROR"], "warnings": count["WARN"],
            "skipped": [f.message for f in findings if f.rule == "SKIP"]}


def write_csv(out, header, rows):
    w = csv.writer(out, lineterminator="\n")
    w.writerow(header)
    w.writerows(rows)


def print_findings(findings, fmt, out, header=None, extra=None):
    if fmt == "json":
        doc = {"findings": [f.as_dict() for f in findings], "summary": {**(extra or {}), **summary(findings)}}
        json.dump(doc, out, indent=2)
        out.write("\n")
    elif fmt == "csv":
        write_csv(out, ["file", "row", "rule", "severity", "message"],
                  [[f.file, f.row, f.rule, f.severity, f.message] for f in findings])
    else:
        if header:
            print(header, file=out)
        for f in findings:
            print(f.text(), file=out)
        s = summary(findings)
        print(f"{s['errors']} errors, {s['warnings']} warnings", file=out)


def cmd_check(args, profile, out):
    audit = load_audit(args.audit)
    sigs = load_signatures(args.signatures) if args.signatures else None
    users = load_users(args.users) if args.users else None
    findings = check(audit, sigs, users, profile)
    counts = {"events": len(audit[1]), "signatures": len(sigs[1]) if sigs else None,
              "accounts": len(users[1]) if users else None}
    header = f"Audit trail: {counts['events']} events" + \
        "".join(f", {v} {k}" for k, v in counts.items() if k != "events" and v is not None)
    print_findings(findings, args.format, out, header, counts)
    return 1 if any(f.severity == "ERROR" for f in findings) else 0


def history_steps(audit, sigs, record):
    """Return the time-ordered steps of one record: audit events in seq order, signatures inline."""
    events = [e for e in order(audit[1]) if e.record_id == record]
    apply_versions(order(audit[1]))
    pending = sorted((s for s in (sigs[1] if sigs else []) if s.record_id == record and s.ts),
                     key=lambda s: s.ts)
    pending += [s for s in (sigs[1] if sigs else []) if s.record_id == record and not s.ts]
    if not events and not pending:
        raise UsageError(f"record {record} is not in the inputs")

    def sig_step(s):
        return {"kind": "signature", "seq": None, "time": hhmm(s.ts) if s.ts else "?", "user": s.user_id,
                "action": "SIGN", "meaning": s.meaning, "printed_name": s.printed_name,
                "field": "", "old": "", "new": "", "version": s.version}

    steps = []
    for e in events:
        while pending and pending[0].ts and e.ts and pending[0].ts < e.ts:
            steps.append(sig_step(pending.pop(0)))
        steps.append({"kind": "event", "seq": e.n, "time": hhmm(e.ts) if e.ts else "?", "user": e.user_id,
                      "action": e.action, "meaning": "", "printed_name": "", "field": e.field,
                      "old": e.old_value, "new": e.new_value, "version": e.version})
    steps += [sig_step(s) for s in pending]
    return steps


def step_text(st):
    if st["kind"] == "signature":
        return f"  ---- {st['time']} SIGN {st['meaning']} by {st['printed_name'] or '(no name)'} (v{st['version']})"
    change = f" {st['field']} {st['old'] or '(empty)'} -> {st['new']}" if st["action"] == "modify" else ""
    return f"  {st['seq']} {st['time']} {st['user']} {st['action']}{change} (v{st['version']})"


def cmd_history(args, profile, out):
    audit = load_audit(args.audit)
    sigs = load_signatures(args.signatures) if args.signatures else None
    steps = history_steps(audit, sigs, args.record)
    if args.format == "json":
        json.dump({"record": args.record, "steps": steps}, out, indent=2)
        out.write("\n")
    elif args.format == "csv":
        cols = list(steps[0])
        write_csv(out, cols, [[st[c] for c in cols] for st in steps])
    else:
        print(f"History {args.record}", file=out)
        for st in steps:
            print(step_text(st), file=out)
    return 0


def cmd_accounts(args, profile, out):
    aname, events = load_audit(args.audit)
    _, users = load_users(args.users)
    findings = sorted(account_rules(aname, events, users, profile))
    ids = list(users) + sorted({e.user_id for e in events if e.user_id and e.user_id not in users})
    rows = []
    for uid in ids:
        u = users.get(uid)
        counts = {a: sum(e.user_id == uid and e.action == a for e in events) for a in ACTIONS}
        rules = sorted({f.rule for f in findings if f"{uid} " in f.message + " "})
        rows.append({"user_id": uid, "display_name": u.display_name if u else "",
                     "account_type": u.account_type if u else "(not in list)",
                     "active_from": u.active_from if u else "", "active_to": u.active_to if u else "",
                     "counts": counts, "rules": rules})
    if args.format == "json":
        doc = {"accounts": rows, "findings": [f.as_dict() for f in findings], "summary": summary(findings)}
        json.dump(doc, out, indent=2)
        out.write("\n")
    elif args.format == "csv":
        write_csv(out, ["user_id", "display_name", "account_type", "active_from", "active_to", *ACTIONS, "rules"],
                  [[r["user_id"], r["display_name"], r["account_type"], r["active_from"], r["active_to"],
                    *r["counts"].values(), " ".join(r["rules"])] for r in rows])
    else:
        print(f"Accounts: {len(rows)} ({len(users)} in the user list); rules {ACCOUNT_RULES}", file=out)
        for r in rows:
            counts = " ".join(f"{a}={n}" for a, n in r["counts"].items() if n)
            flags = f"  [{' '.join(r['rules'])}]" if r["rules"] else ""
            print(f"  {r['user_id']:<10} {r['account_type']:<13} {counts or '(no events)'}{flags}", file=out)
        print_findings(findings, "text", out)
    return 1 if any(f.severity == "ERROR" for f in findings) else 0


def cmd_sample_data(args, profile, out):
    for path in samples.write(args.out):
        print(f"wrote {path}", file=out)
    return 0


def cmd_demo(args, profile, out):
    with tempfile.TemporaryDirectory() as tmp:
        samples.write(tmp)
        d = Path(tmp)
        ns = argparse.Namespace(format="text", audit=d / "audit.csv", signatures=d / "signatures.csv",
                                users=d / "users.csv", record="BR-DEMO-0007")
        code = cmd_check(ns, profile, out)
        print(f"(check exit code {code})", file=out)
        print(file=out)
        cmd_history(ns, profile, out)
    return 0


COMMANDS = {"check": cmd_check, "history": cmd_history, "accounts": cmd_accounts,
            "sample-data": cmd_sample_data, "demo": cmd_demo}


def main(argv=None, out=None):
    out = out or sys.stdout
    args = build_parser().parse_args(argv)
    # The options may come before or after the command; the parsers share one action object each.
    args.format = getattr(args, "format", "text")
    args.profile = getattr(args, "profile", None)
    try:
        profile = load_profile(args.profile)
        return COMMANDS[args.command](args, profile, out)
    except UsageError as e:
        print(f"p11lint: error: {e}", file=sys.stderr)
        return 2
