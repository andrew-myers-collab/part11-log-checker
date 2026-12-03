from pathlib import Path

from p11lint import samples
from tests.helpers import Case

SAMPLES = Path(__file__).resolve().parent.parent / "samples"

# The planted findings, one per rule. scripts/make_samples.py builds the files with a fixed seed.
EXPECTED = [
    ("audit.csv", 20, "ACC003", "WARN"),
    ("audit.csv", 35, "ACC002", "ERROR"),
    ("audit.csv", 51, "LOG021", "ERROR"),
    ("audit.csv", 54, "ACC001", "ERROR"),
    ("audit.csv", 77, "ACC004", "ERROR"),
    ("audit.csv", 92, "ACC005", "WARN"),
    ("audit.csv", 100, "LOG010", "ERROR"),
    ("audit.csv", 108, "SIG004", "ERROR"),
    ("audit.csv", 110, "LOG013", "ERROR"),
    ("audit.csv", 113, "LOG020", "WARN"),
    ("audit.csv", 129, "LOG022", "WARN"),
    ("audit.csv", 143, "LOG011", "ERROR"),
    ("audit.csv", 175, "LOG014", "ERROR"),
    ("audit.csv", 193, "LOG012", "WARN"),
    ("signatures.csv", 6, "SIG006", "WARN"),
    ("signatures.csv", 15, "SIG005", "WARN"),
    ("signatures.csv", 24, "SIG001", "ERROR"),
    ("signatures.csv", 26, "SIG003", "ERROR"),
    ("signatures.csv", 30, "SIG007", "ERROR"),
]
ALL = ["--audit", SAMPLES / "audit.csv", "--signatures", SAMPLES / "signatures.csv", "--users", SAMPLES / "users.csv"]


class SampleTests(Case):
    def test_exact_planted_findings(self):
        code, doc = self.cli_json("check", *ALL)
        self.assertEqual(code, 1)
        got = [(f["file"], f["row"], f["rule"], f["severity"]) for f in doc["findings"]]
        self.assertEqual(got, EXPECTED)

    def test_committed_samples_match_generator(self):
        samples.write(self.dir)
        for name in ("audit.csv", "signatures.csv", "users.csv"):
            self.assertEqual((self.dir / name).read_bytes(), (SAMPLES / name).read_bytes(), name)

    def test_without_users_and_signatures_only_log_rules(self):
        code, doc = self.cli_json("check", "--audit", SAMPLES / "audit.csv")
        rules = {f["rule"] for f in doc["findings"]}
        self.assertEqual(code, 1)
        self.assertEqual(rules, {r for _, _, r, _ in EXPECTED if r.startswith("LOG")} | {"SKIP"})

    def test_demo_runs(self):
        code, out, _ = self.cli("demo")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("Audit trail: 200 events, 30 signatures, 8 accounts"))
        self.assertIn("SIG003 ERROR BR-DEMO-0007 signed at v3 (approval)", out)
        self.assertIn("History BR-DEMO-0007", out)
        self.assertIn("SIGN approval by Demo User Two (v3)", out)
