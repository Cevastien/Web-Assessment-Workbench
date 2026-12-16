import hashlib
import hmac
import json
import os
import time
import unittest
import uuid
from datetime import datetime, timezone
from unittest.mock import patch
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool
from app import main
from app.database import Base
from app.models import SecurityAlert, TrafficEvent
from app.monitoring import record_event

class MonitoringTests(unittest.TestCase):
    def setUp(self):
        self.engine=create_engine("sqlite://",connect_args={"check_same_thread":False},poolclass=StaticPool)
        Base.metadata.create_all(self.engine)
        self.sessions=sessionmaker(bind=self.engine,expire_on_commit=False)
        self.db=self.sessions()
    def tearDown(self):
        main.app.dependency_overrides.clear();self.db.close();self.engine.dispose()
    def event(self,**values):
        return {"id":str(uuid.uuid4()),"source":"website","site":"https://contnental-gym.vercel.app",
            "observed_at":datetime.now(timezone.utc),"source_ip":"192.0.2.10","path":"/login?password=hidden",
            "event_type":"login_failed","status_code":401,**values}
    def test_login_threshold_redaction_and_duplicate_ingestion(self):
        for _ in range(4):record_event(self.db,self.event())
        self.assertEqual(self.db.scalars(select(SecurityAlert)).all(),[])
        event=self.event();record_event(self.db,event);self.db.commit()
        self.assertFalse(record_event(self.db,event))
        alerts=self.db.scalars(select(SecurityAlert)).all()
        self.assertEqual(len(alerts),1);self.assertEqual(alerts[0].rule,"login_burst")
        self.assertEqual(alerts[0].status,"open")
        self.assertTrue(all(row.path=="/login" for row in self.db.scalars(select(TrafficEvent))))
    def test_normal_visits_do_not_generate_attack_alerts(self):
        for _ in range(8):record_event(self.db,self.event(path="/",event_type="http_request",status_code=200))
        self.assertEqual(self.db.scalars(select(SecurityAlert)).all(),[])
        record_event(self.db,self.event(path="/.env",event_type="http_request",status_code=403))
        alert=self.db.scalar(select(SecurityAlert))
        self.assertEqual(alert.severity,"medium")
        self.assertIn("does not prove",alert.details["reason"])
    def test_signed_receiver_rejects_unsigned_data_and_replay_is_deduplicated(self):
        def dependency():yield self.db
        main.app.dependency_overrides[main.get_db]=dependency
        event=self.event();event["observed_at"]=event["observed_at"].isoformat()
        body=json.dumps({"events":[event]}).encode();stamp=str(int(time.time()));key="x"*48
        signature=hmac.new(key.encode(),stamp.encode()+b"."+body,hashlib.sha256).hexdigest()
        with patch.dict(os.environ,{"MONITOR_INGEST_KEY":key}),patch("app.main.SessionLocal",self.sessions),patch("app.main.engine",self.engine),TestClient(main.app) as client:
            self.assertEqual(client.post("/monitoring/ingest",content=body).status_code,401)
            headers={"x-monitor-timestamp":stamp,"x-monitor-signature":signature,"Content-Type":"application/json"}
            self.assertEqual(client.post("/monitoring/ingest",content=body,headers=headers).json()["accepted"],1)
            self.assertEqual(client.post("/monitoring/ingest",content=body,headers=headers).json()["accepted"],0)
            self.assertIn(client.get("/monitoring/overview").status_code,(401,503))
            self.assertIn(client.get("/monitoring/events").status_code,(401,503))

    def test_chart_totals_and_source_filter_agree(self):
        from app.monitoring import build_router
        for _ in range(5): record_event(self.db,self.event())
        record_event(self.db,self.event(source="workbench",event_type="http_request",path="/",status_code=200))
        self.db.commit()
        overview=next(route.endpoint for route in build_router(lambda:None).routes if route.path.endswith("/overview"))
        website=overview(days=7,source="website",db=self.db)
        self.assertEqual(website["summary"]["requests"],5)
        self.assertEqual(sum(row["requests"] for row in website["timeline"]),5)
        self.assertEqual(sum(row["login_failures"] for row in website["timeline"]),5)
        self.assertEqual(website["status_counts"]["open"],1)
        workbench=overview(days=1,source="workbench",db=self.db)
        self.assertEqual(workbench["summary"]["requests"],1)
        self.assertEqual(sum(row["login_failures"] for row in workbench["timeline"]),0)
        self.assertEqual(workbench["status_counts"],{})

    def test_event_history_paginates_beyond_latest_hundred_and_filters_before_paging(self):
        from app.monitoring import build_router
        endpoint=next(route.endpoint for route in build_router(lambda:None).routes if route.path.endswith("/events"))
        for index in range(125):
            record_event(self.db,self.event(source="workbench",source_ip="unknown",event_type="http_request",path=f"/page/{index}",status_code=200))
        for index in range(3):
            record_event(self.db,self.event(source="website",source_ip="unknown",event_type="login_success",path="/login",status_code=200))
        self.db.commit()
        first=endpoint(days=7,source="workbench",page=1,page_size=10,q="",kind="all",db=self.db)
        second=endpoint(days=7,source="workbench",page=2,page_size=10,q="",kind="all",db=self.db)
        last=endpoint(days=7,source="workbench",page=999,page_size=10,q="",kind="all",db=self.db)
        self.assertEqual(first["total"],125)
        self.assertEqual(first["total_pages"],13)
        self.assertEqual(len(first["items"]),10)
        self.assertFalse({row["id"] for row in first["items"]}&{row["id"] for row in second["items"]})
        self.assertEqual(last["page"],13)
        self.assertEqual(len(last["items"]),5)
        search=endpoint(days=7,source="workbench",page=1,page_size=10,q="/page/124",kind="request",db=self.db)
        self.assertEqual(search["total"],1)
        login=endpoint(days=7,source="all",page=1,page_size=25,q="login",kind="login",db=self.db)
        self.assertEqual(login["total"],3)
        self.assertTrue(all(row["source"]=="website" for row in login["items"]))
        wildcard=endpoint(days=7,source="all",page=1,page_size=10,q="%",kind="all",db=self.db)
        self.assertEqual(wildcard["total"],0)
        status=endpoint(days=7,source="website",page=1,page_size=10,q="200",kind="all",db=self.db)
        self.assertEqual(status["total"],3)
        from fastapi import HTTPException
        with self.assertRaises(HTTPException):
            endpoint(days=7,source="all",page=0,page_size=10,q="",kind="all",db=self.db)
