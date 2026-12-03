from tests.helpers import Case, base_trail, ev


class CliTests(Case):
    def audit(self, rows):
        return self.write("audit.csv", list(rows[0]), rows)

    def test_exit_0_when_clean(self):
        code, out, _ = self.cli("check", "--audit", self.audit(base_trail()))
        self.assertEqual(code, 0)
        self.assertIn("0 errors, 0 warnings", out)

    def test_exit_1_on_error(self):
        code, out, _ = self.cli("check", "--audit", self.audit(base_trail() + [ev(9, 5)]))
        self.assertEqual(code, 1)
        self.assertIn("audit.csv:4: LOG010 ERROR seq gap: 4-8 missing", out)

    def test_exit_2_on_usage_error(self):
        self.assertEqual(self.cli("check", "--audit", self.dir / "nope.csv")[0], 2)
        self.assertEqual(self.cli("check")[0], 2)
        self.assertEqual(self.cli("history", "--audit", self.audit(base_trail()), "--record", "X-1")[0], 2)

    def test_json_shape(self):
        audit = self.audit(base_trail() + [ev(4, 3, action="modify", rec="BR-DEMO-0001", field="fill_weight",
                                              old="10.2", new="10.2")])
        code, doc = self.cli_json("check", "--audit", audit)
        self.assertEqual(code, 0)
        self.assertEqual(set(doc), {"findings", "summary"})
        self.assertEqual(set(doc["findings"][0]), {"file", "row", "rule", "severity", "message"})
        warn = [f for f in doc["findings"] if f["rule"] == "LOG020"][0]
        self.assertEqual((warn["file"], warn["row"], warn["severity"]), ("audit.csv", 4, "WARN"))
        self.assertEqual(doc["summary"]["errors"], 0)
        self.assertEqual(doc["summary"]["warnings"], 1)
        # The option also works after the command.
        code, out, _ = self.cli("check", "--audit", audit, "--format", "json")
        self.assertTrue(out.startswith("{"))
