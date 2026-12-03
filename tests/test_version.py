from p11lint.cli import history_steps
from p11lint.inputs import AUDIT_COLUMNS, SIG_COLUMNS, load_audit, load_signatures
from p11lint.rules import apply_versions, order
from tests.helpers import Case, base_trail, ev, sig

REC = "BR-DEMO-0001"


class VersionTests(Case):
    def test_version_counting(self):
        trail = base_trail() + [ev(4, 3, action="modify", rec=REC, field="fill_weight", old="10.2", new="10.4"),
                                ev(5, 4, rec=REC)]
        _, events = load_audit(self.write("audit.csv", AUDIT_COLUMNS, trail))
        apply_versions(order(events))
        self.assertEqual([e.version for e in events], [1, 2, 2, 3, 3])

    def test_delete_ends_the_record(self):
        trail = base_trail() + [ev(4, 3, action="delete", rec=REC),
                                ev(5, 4, rec=REC),
                                ev(6, 5, action="modify", rec=REC, field="fill_weight", old="10.2", new="10.3")]
        self.assertEqual(self.run_rules(trail), [("LOG014", 6)])

    def test_signature_version_lookup(self):
        self.assertEqual(self.rules(base_trail(), [sig("S1", 2, version=2)]), [])
        self.assertEqual(self.rules(base_trail(), [sig("S1", 2, version=3)]), ["SIG008"])

    def test_history_order(self):
        trail = base_trail() + [ev(4, 9, rec=REC)]
        audit = load_audit(self.write("audit.csv", AUDIT_COLUMNS, trail))
        sigs = load_signatures(self.write("signatures.csv", SIG_COLUMNS,
                                          [sig("S1", 5, version=2), sig("S0", 2, meaning="authorship", version=2)]))
        steps = history_steps(audit, sigs, REC)
        self.assertEqual([(s["kind"][0], s["seq"] or s["meaning"]) for s in steps],
                         [("e", 1), ("e", 2), ("e", 3), ("s", "authorship"), ("s", "review"), ("e", 4)])
        self.assertEqual([s["version"] for s in steps], [1, 2, 2, 2, 2, 2])
