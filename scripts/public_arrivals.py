"""One bounded observer of the existing classified live feed, not a new classifier.

No public raw records, no writes to Traffic history, no certification claims.
An admitted visit gets a feed-local sequence, not a person/account identifier.
Native installation is separately required; never invoke on public GET.
"""
from __future__ import annotations
import contextlib
import datetime as dt
import fcntl
import hashlib
import hmac
import json
import os
import secrets
import sqlite3
import stat
import tempfile
import time
import urllib.request
from pathlib import Path

PROJECT = "aoe2hdbets"
ENDPOINT = "http://127.0.0.1:3345/api/projects/aoe2hdbets/live-feed?window_hours=1&limit=100"
ROOT = Path("/var/lib/aoe2war-traffic-arrivals")
SOURCE = Path("/mnt/HC_Volume_105319120/traffic-db/traffic_history.sqlite3")
REGIONS = frozenset("AD AE AF AG AI AL AM AO AQ AR AS AT AU AW AX AZ BA BB BD BE BF BG BH BI BJ BL BM BN BO BQ BR BS BT BV BW BY BZ CA CC CD CF CG CH CI CK CL CM CN CO CR CU CV CW CX CY CZ DE DJ DK DM DO DZ EC EE EG EH ER ES ET FI FJ FK FM FO FR GA GB GD GE GF GG GH GI GL GM GN GP GQ GR GS GT GU GW GY HK HM HN HR HT HU ID IE IL IM IN IO IQ IR IS IT JE JM JO JP KE KG KH KI KM KN KP KR KW KY KZ LA LB LC LI LK LR LS LT LU LV LY MA MC MD ME MF MG MH MK ML MM MN MO MP MQ MR MS MT MU MV MW MX MY MZ NA NC NE NF NG NI NL NO NP NR NU NZ OM PA PE PF PG PH PK PL PM PN PR PS PT PW PY QA RE RO RS RU RW SA SB SC SD SE SG SH SI SJ SK SL SM SN SO SR SS ST SV SX SY SZ TC TD TF TG TH TJ TK TL TM TN TO TR TT TV TW TZ UA UG UM US UY UZ VA VC VE VG VI VN VU WF WS YE YT ZA ZM ZW".split())

def need(ok, why):
    if not ok:
        raise RuntimeError("HOLD_" + why)

def stamp(t):
    return t.astimezone(dt.timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")

def instant(value):
    try:
        result = dt.datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return result.astimezone(dt.timezone.utc) if result.tzinfo else None
    except (ValueError, OverflowError):
        return None

def eligible(row, now):
    if not isinstance(row, dict):
        return False
    state = row.get("classification_state")
    country = row.get("country_code")
    if not isinstance(state, str) or not isinstance(country, str):
        return False
    # Match the existing audience classifier: a known fingerprint alone
    # is not evidence of a current human arrival.
    if (row.get("known_identity_signal") or row.get("known_visitor_confirmed")) and not (
        row.get("authenticated") is True or state == "human_confirmed" or row.get("human_confirmed") is True
    ):
        return False
    # Match the existing overview stale-browser exclusion. Capped day-old
    # telemetry is not a current arrival, even if the latest beacon is fresh.
    for field, cap in (("total_seconds", 86399), ("engaged_seconds", 86399),
                       ("browser_visible_ms", 86399000), ("browser_dwell_ms", 86399000)):
        value = row.get(field)
        if value is None:
            continue
        if type(value) is not int or not 0 <= value < cap:
            return False
    start = instant(row.get("started_at"))
    end = instant(row.get("ended_at"))
    # Delay at least 60s after last activity (not merely session start).
    # The inner 50min start window keeps the feed out
    # of the rolling source boundary and avoid immediate individual tracking.
    return (
        row.get("project_slug") == PROJECT and row.get("route_kind") == "page"
        and state in {"likely_human", "human_confirmed"}
        and row.get("known_automation") is False
        and row.get("route_bundle_spam") is False
        and not row.get("is_burst_cluster")
        and not row.get("is_network_actor_cluster")
        and not row.get("automation_family")
        and row.get("geo_resolved") is True and country in REGIONS
        and type(row.get("suspicious_score")) is int and 0 <= row["suspicious_score"] < 35
        and isinstance(row.get("session_id"), str) and 0 < len(row["session_id"]) <= 512
        and start is not None and end is not None
        and now-dt.timedelta(minutes=50) <= start <= now-dt.timedelta(seconds=60)
        and start <= end <= now-dt.timedelta(seconds=60)
    )

def source_rows(raw, now):
    need(isinstance(raw, dict) and raw.get("ok") is True
         and raw.get("window_hours") == 1
         and isinstance(raw.get("project"), dict)
         and raw["project"].get("slug") == PROJECT, "FEED_SCOPE")
    at = instant(raw.get("generated_at"))
    need(at is not None and now-dt.timedelta(seconds=180) <= at <= now+dt.timedelta(seconds=5), "FEED_AGE")
    rows = raw.get("live_feed")
    # Saturation means we cannot account for the source window, not a zero.
    need(isinstance(rows, list) and len(rows) < 100 and raw.get("visible_count") == len(rows), "FEED_LIMIT")
    return sorted((row for row in rows if eligible(row, now)), key=lambda x: (instant(x["started_at"]), x["session_id"]))

def recorded_visits(db, row):
    """Only a unique browser/session match with a page-view witness qualifies.
    IP/UA alone never claims identity. Ambiguous/missing data yields null.
    The count concerns recorded browser visits, not a person's lifetime."""
    try:
        if not row.get("ip") or not row.get("user_agent") or not row.get("entry_page"):
            return None
        start, end = instant(row["started_at"]), instant(row["ended_at"])
        start = (start-dt.timedelta(seconds=5)).isoformat()
        end = (end+dt.timedelta(seconds=5)).isoformat()
        pairs = db.execute("""SELECT DISTINCT visitor_id,session_id
            FROM traffic_browser_events
            WHERE project_slug=? AND ip=? AND path=? AND user_agent=?
              AND event_type='page_view' AND received_at>=? AND received_at<=?
              AND visitor_id<>'' AND session_id<>'' LIMIT 2""",
            (PROJECT,row["ip"],row["entry_page"],row["user_agent"],start,end)).fetchall()
        if len(pairs) != 1:
            return None
        visitor, session = pairs[0]
        first = db.execute("""SELECT first_seen_at FROM traffic_browser_sessions
            WHERE project_slug=? AND visitor_id=? AND session_id=?""",(PROJECT,visitor,session)).fetchone()
        if not first:
            return None
        marker = db.execute("""SELECT 1 FROM traffic_browser_session_backfills
            WHERE project_slug=? AND visitor_id=?""",(PROJECT,visitor)).fetchone()
        if not marker:
            return None
        n = db.execute("""SELECT count(*) FROM (
            SELECT 1 FROM traffic_browser_sessions WHERE project_slug=? AND visitor_id=?
              AND first_seen_at<=? LIMIT 10)""",(PROJECT,visitor,first[0])).fetchone()[0]
        return n if 1 <= n <= 10 else None
    except (sqlite3.Error, ValueError, KeyError, TypeError, OverflowError):
        return None

def initialize(db):
    db.execute("""CREATE TABLE IF NOT EXISTS arrivals(
        sequence INTEGER PRIMARY KEY AUTOINCREMENT, session_digest TEXT NOT NULL UNIQUE,
        admitted_at TEXT NOT NULL, country_code TEXT NOT NULL, visits INTEGER)""")

def project(db, rows, now, key, lookup):
    need(type(key) is bytes and len(key)==32,"KEY")
    with db:
        for row in rows:
            if not eligible(row, now):
                continue
            private = hmac.new(key, ("aoe2war.arrival.v1\0"+row["session_id"]).encode(), hashlib.sha256).hexdigest()
            if db.execute("SELECT 1 FROM arrivals WHERE session_digest=?",(private,)).fetchone():
                continue
            n = lookup(row)
            if n is not None and (type(n) is not int or not 1 <= n <= 10):
                n = None
            db.execute("INSERT INTO arrivals(session_digest,admitted_at,country_code,visits) VALUES (?,?,?,?)",
                       (private,stamp(now),row["country_code"],n))
        # Retain the last five rows plus dedup keys beyond the one-hour source
        # window. Never expose the digest or exact admission timestamp.
        db.execute("""DELETE FROM arrivals WHERE admitted_at < ? AND sequence NOT IN
                      (SELECT sequence FROM arrivals ORDER BY sequence DESC LIMIT 5)""",
                   (stamp(now-dt.timedelta(days=2)),))
    latest = db.execute("SELECT sequence,country_code,visits FROM arrivals ORDER BY sequence DESC LIMIT 5").fetchall()
    return {"schema":1,"project":PROJECT,"generatedAt":stamp(now),"counter":latest[0][0] if latest else 0,
            "rows":[{"sequence":seq,"countryCode":code,"visits":visits} for seq,code,visits in latest]}

def dir_check(path, uid, mode):
    s=path.lstat()
    need(path.resolve(strict=True)==path and stat.S_ISDIR(s.st_mode) and s.st_uid==uid
         and stat.S_IMODE(s.st_mode)==mode,"DIRECTORY")

def read_key(path):
    # The key is generated exactly once, never regenerated on corrupt state.
    if not os.path.lexists(path):
        need(not (path.parent/"arrivals.sqlite3").exists(),"MISSING_EXISTING_KEY")
        with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600),"wb") as f:
            f.write(secrets.token_bytes(32));f.flush();os.fsync(f.fileno())
        d=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:os.fsync(d)
        finally:os.close(d)
    with os.fdopen(os.open(path,os.O_RDONLY|os.O_NOFOLLOW),"rb") as f:
        s=os.fstat(f.fileno())
        need(stat.S_ISREG(s.st_mode) and s.st_uid==os.geteuid() and stat.S_IMODE(s.st_mode)==0o600
             and s.st_nlink==1 and s.st_size==32,"KEY_CUSTODY")
        return f.read(32)

def fetch():
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *args, **kwargs):
            return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
    with opener.open(ENDPOINT, timeout=15) as response:
        need(response.geturl()==ENDPOINT,"FEED_REDIRECT")
        raw=response.read(2_000_001)
        need(len(raw)<=2_000_000,"FEED_BYTES")
        return json.loads(raw)

def main():
    need(os.getuid()==os.geteuid()==1000,"DEDICATED_TRAFFIC_USER")
    os.umask(0o077)
    dir_check(ROOT,0,0o755)
    private, public = ROOT/"private", ROOT/"public"
    dir_check(private,1000,0o700);dir_check(public,1000,0o755)
    lock=os.open(private,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        now=dt.datetime.now(dt.timezone.utc)
        raw=fetch()
        now=dt.datetime.now(dt.timezone.utc)
        rows=source_rows(raw,now)
        key=read_key(private/"dedup.key")
        # Native Traffic DB is a fixed read-only source, never a ledger target.
        need(SOURCE.resolve(strict=True)==SOURCE and SOURCE.is_file(),"SOURCE_DB")
        ledger=private/"arrivals.sqlite3"
        if not os.path.lexists(ledger):
            need(not os.path.lexists(public/"current.json"),"MISSING_EXISTING_LEDGER")
        if os.path.lexists(ledger):
            s=ledger.lstat()
            need(stat.S_ISREG(s.st_mode) and s.st_uid==1000 and s.st_nlink==1 and stat.S_IMODE(s.st_mode)==0o600,"LEDGER_CUSTODY")
        with contextlib.closing(sqlite3.connect(ledger,timeout=2)) as db, contextlib.closing(sqlite3.connect(SOURCE.as_uri()+"?mode=ro",uri=True,timeout=1)) as source:
            source.execute("PRAGMA query_only=ON")
            deadline=time.monotonic()+5
            source.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
            db.execute("PRAGMA synchronous=FULL")
            initialize(db)
            result=project(db,rows,now,key,lambda row:recorded_visits(source,row))
        # Private state commits before public projection. A crash can be
        # resumed without duplicate increments; old published rows stay valid.
        fd,name=tempfile.mkstemp(prefix=".arrivals-",dir=public)
        try:
            with os.fdopen(fd,"wb") as f:
                os.fchmod(f.fileno(),0o644)
                f.write(json.dumps(result,separators=(",",":"),allow_nan=False).encode()+b"\n")
                f.flush();os.fsync(f.fileno())
            os.replace(name,public/"current.json")
            d=os.open(public,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try:os.fsync(d)
            finally:os.close(d)
        finally:
            if os.path.lexists(name):os.unlink(name)
        print(json.dumps({"state":"pass","counter":result["counter"],"rows":len(result["rows"])}))
    finally:
        os.close(lock)

if __name__=="__main__":
    main()
