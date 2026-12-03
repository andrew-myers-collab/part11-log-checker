from datetime import timedelta

from p11lint.inputs import AUDIT_COLUMNS, load_audit, parse_ts
from tests.helpers import Case, base_trail, ev


class ParseTests(Case):
    def test_offset_z(self):
        ts = parse_ts("2026-03-02T13:15:07Z")
        self.assertEqual(ts.utcoffset(), timedelta(0))
        self.assertEqual(self.rules([ev(1, 0, ts="2026-03-02T13:15:07Z")]), [])

    def test_offset_plus_zero(self):
        self.assertEqual(parse_ts("2026-03-02T13:15:07+00:00").utcoffset(), timedelta(0))

    def test_offset_minus_five(self):
        a, b = parse_ts("2026-03-02T08:15:07-05:00"), parse_ts("2026-03-02T13:15:07Z")
        self.assertEqual(a.utcoffset(), timedelta(hours=-5))
        self.assertEqual(a, b)

    def test_no_offset_is_log002(self):
        self.assertIsNone(parse_ts("2026-03-02T08:15:07"))
        self.assertEqual(self.rules([ev(1, 0, ts="2026-03-02T08:15:07")]), ["LOG002"])
        self.assertEqual(self.rules([ev(1, 0, ts="03/02/2026 08:15")]), ["LOG002"])

    def test_bom_header(self):
        path = self.write("audit.csv", AUDIT_COLUMNS, base_trail(), bom=True)
        self.assertTrue(path.read_bytes().startswith(b"\xef\xbb\xbf"))
        name, rows = load_audit(path)
        self.assertEqual((name, len(rows), rows[0].seq), ("audit.csv", 3, "1"))

    def test_missing_column_exit_2(self):
        path = self.write("audit.csv", AUDIT_COLUMNS[:-1], [{c: "x" for c in AUDIT_COLUMNS[:-1]}])
        code, _, err = self.cli("check", "--audit", path)
        self.assertEqual(code, 2)
        self.assertIn("missing column(s): reason", err)
