from tests.helpers import Case, base_trail, ev, user

REC = "BR-DEMO-0001"
USERS = [user("u.demo01"), user("admin01", kind="generic"), user("svc-demo", kind="service")]


class AccountRuleTests(Case):
    def test_clean_is_silent(self):
        trail = [ev(1, 0, action="login")] + [dict(e, seq=e["seq"] + 1) for e in base_trail()] + \
                [ev(5, 4, action="logout")]
        self.assertEqual(self.rules(trail, users=USERS), [])

    def test_acc001_unknown_user(self):
        self.assertEqual(self.run_rules(base_trail() + [ev(4, 3, user="u.demo99", rec=REC)], users=USERS),
                         [("ACC001", 4)])

    def test_acc002_generic_account_changes(self):
        trail = base_trail() + [ev(4, 3, user="admin01", action="modify", rec=REC, field="fill_weight",
                                   old="10.2", new="10.4")]
        self.assertEqual(self.rules(trail, users=USERS), ["ACC002"])
        # A regex match counts as generic even when the list says "named"; a view is not a change.
        named_qa = base_trail() + [ev(4, 3, user="qa", action="sign", rec=REC), ev(5, 4, user="admin01", rec=REC)]
        self.assertEqual(self.rules(named_qa, users=USERS + [user("qa")]), ["ACC002"])

    def test_acc003_session_overlap(self):
        far = base_trail() + [ev(4, 10, rec=REC, ws="WS-DEMO-02")]
        self.assertEqual(self.rules(far, users=USERS), ["ACC003"])
        short = [ev(1, 0, action="create", rec=REC), ev(2, 1, action="logout"),
                 ev(3, 2, rec=REC, ws="WS-DEMO-02")]  # logout before the move: no overlap
        self.assertEqual(self.rules(short, users=USERS), [])

    def test_acc004_inactive_account(self):
        users = [user("u.demo01", end="2026-02-15")]
        self.assertEqual(self.rules(base_trail()[:1], users=users), ["ACC004"])
        self.assertEqual(self.rules(base_trail()[:1], users=[user("u.demo01", start="2026-03-03")]), ["ACC004"])
        self.assertEqual(self.rules(base_trail()[:1], users=[user("u.demo01", end="2026-03-02")]), [])

    def test_acc005_failed_login_burst(self):
        fails = [ev(i, i * 2, action="failed_login") for i in range(1, 6)]
        self.assertEqual(self.run_rules(fails, users=USERS), [("ACC005", 5)])
        self.assertEqual(self.rules(fails[:4], users=USERS), [])
        spread = [ev(i, i * 3, action="failed_login") for i in range(1, 6)]  # 12 min span
        self.assertEqual(self.rules(spread, users=USERS), [])
