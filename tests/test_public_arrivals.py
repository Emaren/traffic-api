import datetime as dt
import sqlite3
from contextlib import closing
import unittest
from scripts.public_arrivals import eligible,initialize,project,source_rows

NOW=dt.datetime(2026,11,28,23,tzinfo=dt.timezone.utc)
def row(**changes):
    return dict(project_slug="aoe2hdbets",route_kind="page",classification_state="likely_human",known_automation=False,route_bundle_spam=False,geo_resolved=True,country_code="CA",suspicious_score=0,session_id="private|203.0.113.4|time",started_at="2026-11-28T22:55:00+00:00",ended_at="2026-11-28T22:59:00+00:00",**{})|changes

class Arrivals(unittest.TestCase):
    def test_exclusions(self):
        self.assertTrue(eligible(row(),NOW))
        for change in [dict(known_automation=True),dict(classification_state="candidate"),dict(classification_state="bot"),dict(route_kind="api"),dict(suspicious_score=35),dict(country_code="ZZ"),dict(geo_resolved=False),dict(automation_family="crawler"),dict(started_at="2026-11-28T22:59:50Z"),dict(started_at="2026-11-28T21:50:00Z")]:
            self.assertFalse(eligible(row(**change),NOW))
    def test_known_identity_requires_current_human_evidence(self):
        self.assertFalse(eligible(row(known_visitor_confirmed=True),NOW))
        self.assertFalse(eligible(row(known_identity_signal=True),NOW))
        self.assertFalse(eligible(row(known_visitor_confirmed=True,authenticated="true"),NOW))
        self.assertTrue(eligible(row(known_visitor_confirmed=True,authenticated=True),NOW))
        self.assertTrue(eligible(row(known_visitor_confirmed=True,classification_state="human_confirmed"),NOW))
        self.assertFalse(eligible(row(is_network_actor_cluster=True),NOW))
    def test_delay_applies_to_last_activity(self):
        self.assertTrue(eligible(row(ended_at="2026-11-28T22:59:00Z"),NOW))
        self.assertFalse(eligible(row(ended_at="2026-11-28T22:59:01Z"),NOW))
        self.assertFalse(eligible(row(ended_at="2026-11-28T23:00:00Z"),NOW))
    def test_malformed_input_fails_closed(self):
        for changes in [dict(country_code=[]),dict(classification_state={}),dict(country_code=None)]:
            self.assertFalse(eligible(row(**changes),NOW))
        payload=dict(ok=True,window_hours=1,project=None,generated_at=NOW.isoformat(),visible_count=0,live_feed=[])
        with self.assertRaisesRegex(RuntimeError,"FEED_SCOPE"):
            source_rows(payload,NOW)
    def test_stable_counter_and_private_projection(self):
        with closing(sqlite3.connect(":memory:")) as db:
            initialize(db)
            p=project(db,[row()],NOW,b"k"*32,lambda _:2)
            self.assertEqual(p["rows"],[dict(sequence=1,countryCode="CA",visits=2)])
            self.assertNotIn("203.0.113.4",str(p))
            self.assertEqual(project(db,[row()],NOW,b"k"*32,lambda _:3)["counter"],1)
            p=project(db,[row(session_id=str(i)) for i in range(7)],NOW,b"k"*32,lambda _:None)
            self.assertEqual(p["counter"],8)
            self.assertEqual([r["sequence"] for r in p["rows"]],[8,7,6,5,4])
    def test_scope_age_and_saturation(self):
        payload=dict(ok=True,window_hours=1,project={"slug":"aoe2hdbets"},generated_at=NOW.isoformat(),visible_count=1,live_feed=[row()])
        self.assertEqual(len(source_rows(payload,NOW)),1)
        for changed in [dict(window_hours=24),dict(generated_at="2026-11-28T22:50:00Z"),dict(visible_count=100,live_feed=[row()]*100)]:
            with self.assertRaises(RuntimeError):source_rows(payload|changed,NOW)

    def test_upstream_feed_excludes_stale_browser_telemetry(self):
        from unittest.mock import patch
        from app.services.traffic import overview
        clean=row(session_id="synthetic-clean")
        stale=[row(session_id="synthetic-stale-"+field, **{field:cap}) for field,cap in [("total_seconds",86399),("engaged_seconds",86399),("browser_visible_ms",86399000),("browser_dwell_ms",86399000)]]
        malformed=row(session_id="synthetic-malformed",browser_visible_ms="invalid")
        with patch.object(overview,"_build_session_snapshot",return_value={"sessions":[clean,*stale,malformed]}),patch.object(overview,"iso_now",return_value=NOW.isoformat()):
            payload=overview.build_project_live_feed(project_slug="aoe2hdbets",window_hours=1,limit=100)
        self.assertEqual(payload["visible_count"],6)
        self.assertEqual(source_rows(payload,NOW),[clean])
        with closing(sqlite3.connect(":memory:")) as db:
            initialize(db)
            self.assertEqual(project(db,source_rows(payload,NOW),NOW,b"k"*32,lambda _:None)["counter"],1)

if __name__=="__main__":unittest.main()
