import json

from p11lint.inputs import DEFAULT_PROFILE, load_profile
from tests.helpers import Case, base_trail, ev


class ProfileTests(Case):
    def test_defaults(self):
        p = load_profile()
        for k, v in DEFAULT_PROFILE.items():
            self.assertEqual(p[k], v)
        self.assertEqual(p["clock_tolerance_s"], 120)
        self.assertEqual(len(p["_generic_re"]), 5)

    def test_override_reason_list(self):
        path = self.dir / "profile.json"
        path.write_text(json.dumps({"reason_required": ["delete"]}))
        trail = base_trail() + [ev(4, 3, action="modify", rec="BR-DEMO-0001", field="fill_weight",
                                   old="10.2", new="10.4", reason="")]
        self.assertEqual(self.rules(trail), ["LOG021"])
        self.assertEqual(self.rules(trail, profile=load_profile(path)), [])

    def test_bad_regex_exit_2(self):
        path = self.dir / "profile.json"
        path.write_text(json.dumps({"generic_patterns": ["^admin", "(unclosed"]}))
        audit = self.write("audit.csv", list(base_trail()[0]), base_trail())
        code, _, err = self.cli("--profile", path, "check", "--audit", audit)
        self.assertEqual(code, 2)
        self.assertIn("bad generic_patterns regex", err)

    def test_skipped_rules_listed(self):
        audit = self.write("audit.csv", list(base_trail()[0]), base_trail())
        code, out, _ = self.cli("check", "--audit", audit)
        skips = [line for line in out.splitlines() if " SKIP " in line]
        self.assertEqual(skips, ["-:0: SKIP INFO ACC001-ACC005 skipped: no --users file",
                                 "-:0: SKIP INFO SIG001-SIG008 skipped: no --signatures file"])
        self.assertEqual(code, 0)
