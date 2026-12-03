from tests.helpers import Case, base_trail, ev

REC = "BR-DEMO-0001"


def mod(seq, minute, old, new, reason="r", field="fill_weight", rec=REC):
    return ev(seq, minute, action="modify", rec=rec, field=field, old=old, new=new, reason=reason)


class LogRuleTests(Case):
    def test_clean_trail_is_silent(self):
        self.assertEqual(self.rules(base_trail() + [mod(4, 3, "10.2", "10.4")]), [])

    def test_log001_empty_required_cell(self):
        self.assertEqual(self.run_rules([ev(1, 0, user="")]), [("LOG001", 1)])
        self.assertEqual(self.rules(base_trail() + [mod(4, 3, "10.2", "")]), ["LOG001"])
        self.assertEqual(self.rules([ev(1, 0, action="login")]), [])  # login needs no record

    def test_log003_unknown_action(self):
        self.assertEqual(self.rules([ev(1, 0, action="approve")]), ["LOG003"])

    def test_log010_gap(self):
        found = self.run_rules(base_trail() + [ev(7, 5, rec=REC)])
        self.assertEqual(found, [("LOG010", 4)])
        self.assertEqual(self.rules(base_trail() + [ev(4, 5, rec=REC)]), [])

    def test_log011_duplicate(self):
        self.assertEqual(self.run_rules(base_trail() + [ev(3, 5, rec=REC)]), [("LOG011", 4)])

    def test_log012_clock_back(self):
        back = base_trail() + [ev(4, 0, rec=REC, ts="2026-03-02T07:50:00-05:00")]
        self.assertEqual(self.rules(back), ["LOG012"])
        small = base_trail() + [ev(4, 1, rec=REC)]  # 60 s back is inside the 120 s tolerance
        self.assertEqual(self.rules(small), [])

    def test_log013_before_create_and_second_create(self):
        self.assertEqual(self.run_rules([ev(1, 0, rec=REC)] + [dict(e, seq=e["seq"] + 1) for e in base_trail()]),
                         [("LOG013", 1)])
        self.assertEqual(self.rules(base_trail() + [ev(4, 3, action="create", rec=REC)]), ["LOG013"])

    def test_log014_after_delete(self):
        trail = base_trail() + [ev(4, 3, action="delete", rec=REC), ev(5, 4, action="sign", rec=REC)]
        self.assertEqual(self.rules(trail), ["LOG014"])
        self.assertEqual(self.rules(base_trail() + [ev(4, 3, action="delete", rec=REC)]), [])

    def test_log020_no_change(self):
        self.assertEqual(self.rules(base_trail() + [mod(4, 3, "10.2", "10.2")]), ["LOG020"])

    def test_log021_no_reason(self):
        self.assertEqual(self.rules(base_trail() + [mod(4, 3, "10.2", "10.4", reason="")]), ["LOG021"])
        self.assertEqual(self.rules(base_trail() + [ev(4, 3, action="delete", rec=REC, reason="")]), ["LOG021"])
        self.assertEqual(self.rules(base_trail() + [ev(4, 3, rec=REC, reason="")]), [])  # view needs none

    def test_log022_missing_entry(self):
        self.assertEqual(self.rules(base_trail() + [mod(4, 3, "10.3", "10.4")]), ["LOG022"])
        other = base_trail() + [mod(4, 3, "", "LOT-DEMO-1", field="lot_number")]
        self.assertEqual(self.rules(other), [])
