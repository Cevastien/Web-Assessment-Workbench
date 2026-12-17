import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch
from sqlalchemy import select
from app.models import ActivityEvent, Scan, Target
from app import main
import test_local_auth as auth_tests

class AuditLogTests(unittest.TestCase):
    login = auth_tests.LocalAdminTests.login
    def setUp(self):
        auth_tests.LocalAdminTests.setUp(self)
        self.sessions_patch = patch("app.main.SessionLocal", self.sessions)
        self.sessions_patch.start()
        self.headers = {"Origin": "http://localhost:3000"}
    def tearDown(self):
        self.sessions_patch.stop()
        auth_tests.LocalAdminTests.tearDown(self)

    def test_authentication_and_idempotent_signout(self):
        self.assertEqual(self.client.get("/audit-log").status_code, 401)
        self.assertEqual(self.login().status_code, 200)
        self.client.post("/auth/logout", headers=self.headers)
        self.client.post("/auth/logout", headers=self.headers)
        with self.sessions() as db:
            actions = list(db.scalars(select(ActivityEvent.action)))
        self.assertEqual(actions.count("signed_in"), 1)
        self.assertEqual(actions.count("signed_out"), 1)
        self.assertEqual(self.client.get("/audit-log").status_code, 401)

    def test_history_is_paginated_beyond_500_with_preserved_snapshots(self):
        with self.sessions() as db:
            for i in range(505):
                db.add(ActivityEvent(id=f"event-{i:04}", user_email="reviewer@example.test", user_surname="Reviewer",
                    action="finding_reviewed", scan_id="removed-scan", finding_title="Retained finding", target_name="Retained target",
                    details={"decision": "confirmed"}, created_at=datetime(2026,1,1,tzinfo=timezone.utc)+timedelta(seconds=i)))
            db.commit()
        self.login()
        first = self.client.get("/audit-log",params={"action":"finding_reviewed","page_size":10}).json()
        last = self.client.get("/audit-log",params={"action":"finding_reviewed","page_size":10,"page":51}).json()
        self.assertEqual((first["total"],first["pages"],len(last["events"])),(505,51,5))
        self.assertEqual(last["events"][-1]["id"],"event-0000")
        self.assertEqual(first["events"][0]["scan_id"],"removed-scan")
        self.assertEqual(first["events"][0]["target_name"],"Retained target")
        self.assertTrue(first["events"][0]["created_at"].endswith("+00:00"))
        self.assertFalse({e["id"] for e in first["events"]} & {e["id"] for e in last["events"]})

    def test_literal_search_safe_details_and_empty_state(self):
        with self.sessions() as db:
            db.add(ActivityEvent(id="safe",user_email="reviewer@example.test",user_surname="Reviewer",
                action="finding_reviewed",target_name="Gym_%",details={"decision":"confirmed","api_key":"do-not-return","notes":"private"}))
            db.commit()
        self.login()
        result = self.client.get("/audit-log",params={"search":"GYM_%"}).json()
        self.assertEqual(result["total"],1)
        self.assertEqual(result["events"][0]["details"],{"decision":"confirmed"})
        self.assertNotIn("do-not-return",str(result))
        self.assertEqual(self.client.get("/audit-log",params={"search":"%"}).json()["total"],1)
        empty = self.client.get("/audit-log",params={"search":"not-recorded","page":99}).json()
        self.assertEqual((empty["total"],empty["page"],empty["pages"]),(0,1,1))

    def test_target_changes_and_pagination_validation(self):
        self.login()
        for params in ({"page":0},{"page_size":51},{"search":"x"*201}):
            self.assertEqual(self.client.get("/audit-log",params=params).status_code,422)
        target={"name":"Audit target","url":"https://93.184.216.34/","owner_contact":"Owner",
                "authorized":True,"in_scope":["https://93.184.216.34/"],"out_of_scope":[]}
        with patch.dict("os.environ",{"ALLOW_CUSTOM_TARGETS":"true"}):
            for _ in range(2):
                self.assertEqual(self.client.post("/targets/validate",headers=self.headers,json=target).status_code,200)
        rows=self.client.get("/audit-log",params={"search":"Audit target"}).json()["events"]
        self.assertEqual({r["action"] for r in rows},{"target_registered","target_updated"})
        self.assertTrue(all(r["user_surname"]=="admin" for r in rows))
        self.assertEqual(rows[0]["details"]["in_scope_count"],1)

    def test_only_successful_exports_are_logged(self):
        with self.sessions() as db:
            db.add(Target(id="target",name="Audit report target",url="https://93.184.216.34/",owner_contact="Owner",
                          in_scope=["https://93.184.216.34/"],out_of_scope=[],authorization_confirmed=True))
            db.add(Scan(id="report",target_id="target",source="Test observation",status="complete", configuration={}, raw_output={}))
            db.commit()
        self.login()
        for suffix,media in (("","text/html"),("/pdf","application/pdf")):
            response=self.client.get("/reports/report"+suffix)
            self.assertEqual(response.status_code,200)
            self.assertIn(media,response.headers["content-type"])
        self.assertEqual(self.client.get("/reports/missing/pdf").status_code,404)
        result=self.client.get("/audit-log",params={"action":"report_exported"}).json()
        self.assertEqual(result["total"],2)
        self.assertEqual({e["details"]["format"] for e in result["events"]},{"HTML","PDF"})
        self.assertTrue(all(e["user_email"]=="admin@workbench.local" for e in result["events"]))
