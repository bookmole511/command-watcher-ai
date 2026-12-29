"""Feedback through authenticated API and real console, synthetic inputs."""
from unittest import TestCase, skipUnless

from sqlalchemy import insert, select
from src.access.schema import audit, index_metadata, index_deletions, feedback_reviews
from tests import test_d02_investigation as base, test_analyst_console as browser


class Fixture(base.D02InvestigationTests):
    __test__ = False

    def setUp(self):
        super().setUp()
        index_metadata.create_all(self.engine)
        for user in (self.alice, self.bob):
            self.store.grant(user, scope_id="a", host_id="h1", actor_id="x", role="baseline_approver")
        with self.engine.begin() as conn:
            self._event(conn, event_id="similar", scope="a", host="h1", actor="x",
                        session=None, source="other", occurred=base.NOW.replace(tzinfo=None))
            self._alert_bundle(conn, scope="a", event_id="similar", detection_id="similar",
                               alert_id="similar", publication="other", grouping="other")

    def propose(self, label):
        h = self.headers(self.login("alice"))
        result = self.client.patch("/api/v2/alerts/al-dup?scope_id=a", headers=h, json={
            "workflow": True, "status": "resolved", "feedback": label, "expected_version": 1})
        self.assertEqual(result.status_code, 200)
        return h


def load_tests(loader, tests, pattern):
    return loader.loadTestsFromTestCase(ReviewTests)


class ReviewTests(TestCase):
    def setUp(self):
        self.f = Fixture()
        self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.url = "/api/v2/feedback"
        self.bob = self.f.headers(self.f.login("bob"))

    def report(self, headers):
        return self.f.client.get(self.url, headers=headers).json()

    def test_approval_is_independent_scoped_and_revocable_by_reopen(self):
        alice = self.f.propose("normal")
        before = self.report(alice)
        self.assertEqual(before["groups"], [])
        self.assertEqual((before["rates"][0]["normal"], before["rates"][0]["total"]), (1, 2))
        candidate = before["candidates"][0]
        body = {key: candidate[key] for key in ("alert_id", "scope_id", "version", "evidence_key")}
        body["decision"] = "approved"
        def post(headers, **changes):
            return self.f.client.post(self.url, headers=headers, json={**body, **changes}).status_code
        self.assertEqual(post(alice), 403)
        self.assertEqual(post(self.bob, version=9), 412)
        self.assertEqual(post(self.bob), 200)
        self.assertEqual(post(self.bob), 412)
        report = self.report(alice)
        self.assertFalse(report["groups"][0]["priority"])
        self.assertEqual(report["candidates"][0]["reviewer"], "bob")
        with self.f.engine.connect() as conn:
            self.assertEqual(conn.scalar(select(feedback_reviews.c.reviewer)), self.f.bob)
            self.assertEqual(conn.scalar(select(audit.c.principal_id).where(
                audit.c.operation == "feedback.approved")), self.f.bob)
        self.f.client.patch("/api/v2/alerts/al-dup?scope_id=a", headers=alice,
                            json={"expected_version": 2, "status": "reopened"})
        self.assertEqual(self.report(alice)["groups"], [])

    def test_deleted_and_out_of_scope(self):
        self.f.propose("abnormal")
        carol = self.f.headers(self.f.login("carol"))
        self.assertEqual(self.report(carol)["candidates"], [])
        with self.f.engine.begin() as conn:
            conn.execute(insert(index_deletions).values(scope_id="a", event_id="evt-dup",
                         requested_at=base.NOW.replace(tzinfo=None)))
        self.assertEqual(self.report(self.bob)["candidates"], [])

    @skipUnless(browser.CHROMIUM, "local Chromium")
    def test_priority_in_browser(self):
        # Use the same TestClient for setup and interactive review.
        self.f.propose("abnormal")
        self.f.setUp = lambda: None
        browser.ConsoleTests.open_console(self, self.f, "bob")
        self.page.click("#reviews summary")
        self.page.click("#review-refresh")
        self.page.get_by_role("button", name="승인", exact=True).click()
        self.expect(self.page.locator("#review-results")).to_contain_text("우선 검토 · h1")
        self.expect(self.page.locator("#review-results")).to_contain_text("검토 bob")
