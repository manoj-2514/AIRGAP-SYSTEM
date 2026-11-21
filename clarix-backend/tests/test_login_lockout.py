import json
import unittest

from clarix.web.core import Dispatcher, Request
from clarix.web.routes import ROUTES
from tests.helpers import Env


class FailedLoginLockoutTests(Env):
    tokens = {"a" * 24: "Ada"}
    roles = {"a" * 24: "admin"}

    def setUp(self):
        super().setUp()
        self.now = [1000.0]
        self.dispatch = Dispatcher(self.ctx, ROUTES, clock=lambda: self.now[0])

    def login(self, token, client="192.0.2.4"):
        return self.dispatch(Request("GET", "/api/session", headers={"authorization": f"Bearer {token}"}, client=client))

    def test_fifth_failure_locks_address_and_lockout_is_audited_without_token(self):
        wrong = "wrong-secret-never-store-this"
        statuses = [self.login(wrong)[0] for _ in range(5)]
        self.assertEqual(statuses, [401] * 5)
        status, body, _ = self.login(wrong)
        self.assertEqual(status, 429)
        self.assertEqual(body["error"]["message"], "Too many attempts, try again later")
        events = [event for event in self.ctx.audit.list() if event["component"] == "Authentication"]
        self.assertEqual(len(events), 6)
        self.assertNotIn(wrong, json.dumps(events))
        self.assertTrue(self.ctx.audit.verify()["ok"])

    def test_correct_token_works_after_lockout_using_injected_clock(self):
        for _ in range(5):
            self.login("wrong-token-value")
        self.assertEqual(self.login("a" * 24)[0], 429)
        self.now[0] += 300
        status, body, _ = self.login("a" * 24)
        self.assertEqual((status, body), (200, {"role": "admin", "name": "Ada"}))

    def test_failures_older_than_ten_minutes_do_not_count(self):
        for _ in range(4):
            self.login("wrong-token-value", client="192.0.2.5")
        self.now[0] += 601
        self.assertEqual(self.login("wrong-token-value", client="192.0.2.5")[0], 401)
        self.assertEqual(self.login("a" * 24, client="192.0.2.5")[0], 200)


if __name__ == "__main__":
    unittest.main()
