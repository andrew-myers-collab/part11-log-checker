from tests.helpers import Case, base_trail, ev, sig

REC = "BR-DEMO-0001"


def mod(seq, minute, old, new, field="fill_weight", user="u.demo01"):
    return ev(seq, minute, user=user, action="modify", rec=REC, field=field, old=old, new=new)


def release_trail(meanings):
    """Clean data, sign events for each meaning, then status -> released."""
    trail = base_trail()[:2] + [mod(3, 2, "", "in_review", field="status")]
    sigs = []
    for n, m in enumerate(meanings):
        trail.append(ev(4 + n, 3 + n, user=f"u.demo0{n + 2}", action="sign", rec=REC))
        sigs.append(sig(f"S{n}", 3 + n, user=f"u.demo0{n + 2}", name=f"Demo User {n + 2}", meaning=m, version=3))
    trail.append(mod(4 + len(meanings), 9, "in_review", "released", field="status", user="u.demo02"))
    return trail, sigs


class SigRuleTests(Case):
    def test_clean_is_silent(self):
        self.assertEqual(self.rules(base_trail(), [sig("S1", 2, version=2)]), [])

    def test_sig001_empty_cells(self):
        self.assertEqual(self.run_rules(base_trail(), [sig("S1", 2, name="", version=2)]), [("SIG001", 1)])

    def test_sig002_unknown_meaning(self):
        self.assertEqual(self.rules(base_trail(), [sig("S1", 2, meaning="witness", version=2)]), ["SIG002"])

    def test_sig003_modified_after_signature(self):
        trail = base_trail() + [mod(4, 5, "10.2", "10.4")]
        self.assertEqual(self.rules(trail, [sig("S1", 2, version=2)]), ["SIG003"])

    def test_sig003_release_change_is_not_counted(self):
        trail, sigs = release_trail(["review", "approval"])
        self.assertEqual(self.rules(trail, sigs), [])

    def test_sig004_release_without_required_meaning(self):
        trail, sigs = release_trail(["approval"])
        found = self.run_rules(trail, sigs)
        self.assertEqual(found, [("SIG004", len(trail))])

    def test_sig005_no_sign_event(self):
        self.assertEqual(self.rules(base_trail()[:2], [sig("S1", 2, version=2)]), ["SIG005"])
        late = base_trail()  # the sign event is 3 min after the signature
        self.assertEqual(self.rules(late, [sig("S1", 2, version=2, ts="2026-03-02T07:59:00-05:00")]), ["SIG005"])

    def test_sig006_segregated_meanings(self):
        trail = base_trail() + [ev(4, 3, action="sign", rec=REC)]
        sigs = [sig("S1", 2, meaning="authorship", version=2), sig("S2", 3, meaning="approval", version=2)]
        self.assertEqual(self.run_rules(trail, sigs), [("SIG006", 2)])
        sigs[1]["meaning"] = "review"
        self.assertEqual(self.rules(trail, sigs), [])

    def test_sig007_one_user_two_names(self):
        trail = base_trail() + [ev(4, 3, action="sign", rec=REC)]
        sigs = [sig("S1", 2, version=2), sig("S2", 3, name="D. User One", meaning="approval", version=2)]
        self.assertEqual(self.run_rules(trail, sigs), [("SIG007", 2)])

    def test_sig007_two_users_one_name(self):
        trail = base_trail() + [ev(4, 3, user="u.demo02", action="sign", rec=REC)]
        sigs = [sig("S1", 2, version=2), sig("S2", 3, user="u.demo02", meaning="approval", version=2)]
        self.assertEqual(self.run_rules(trail, sigs), [("SIG007", 2)])
