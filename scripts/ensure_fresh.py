#!/usr/bin/env python3
"""Free fallback for the 4 AM checks. GitHub's schedule trigger can run hours late or skip a day
(Dec 9 reports landed at 6:46 PM CT). For each daily workflow, look for a successful run created since
03:00 America/Chicago today; if there is none, start it with workflow_dispatch and wait for it.
Usage: python3 scripts/ensure_fresh.py [--check-only] [--wait-min 15]
Exit 0 = every check has a run from today (after any fallback), 1 = still missing/failed. Needs the gh CLI logged in.
"""
import json, subprocess, sys, time
from datetime import datetime, timezone
from zoneinfo import ZoneInfo
REPO = "johngee518/agenttoolbox-monitor"
WORKFLOWS = (sys.argv[sys.argv.index("--only") + 1].split(",") if "--only" in sys.argv else ["freshness-daily.yml", "ux-check-daily.yml", "tool-scan-daily.yml", "seo-daily.yml"])
CT = ZoneInfo("America/Chicago")
check_only = "--check-only" in sys.argv
wait_min = int(sys.argv[sys.argv.index("--wait-min") + 1]) if "--wait-min" in sys.argv else 15

def gh(*a):
    return subprocess.run(["gh", *a, "-R", REPO], capture_output=True, text=True)

def runs(wf):
    r = gh("run", "list", "-w", wf, "-L", "15", "--json", "databaseId,createdAt,conclusion,status,event")
    if r.returncode: raise SystemExit("gh run list failed: " + r.stderr.strip())
    return json.loads(r.stdout)

since = datetime.now(CT).replace(hour=3, minute=0, second=0, microsecond=0).astimezone(timezone.utc)
def fresh(wf):
    for x in runs(wf):
        t = datetime.fromisoformat(x["createdAt"].replace("Z", "+00:00"))
        if t >= since and x["conclusion"] == "success": return x
    return None
def running(wf):
    return [x for x in runs(wf) if x["status"] in ("queued", "in_progress")]

bad = []
for wf in WORKFLOWS:
    if fresh(wf): print(f"ok       {wf}: successful run since 3 AM CT today"); continue
    if check_only: print(f"STALE    {wf}: no successful run since 3 AM CT today"); bad.append(wf); continue
    if not running(wf):
        d = gh("workflow", "run", wf)
        if d.returncode: print(f"FAILED   {wf}: dispatch error: {d.stderr.strip()}"); bad.append(wf); continue
        print(f"dispatch {wf}: started by fallback"); time.sleep(8)
    else: print(f"waiting  {wf}: a run is already in progress")
    end = time.time() + wait_min * 60; done = None
    while time.time() < end:
        done = fresh(wf)
        if done or not running(wf): break
        time.sleep(20)
    done = done or fresh(wf)
    print(("ok       " if done else "FAILED   ") + f"{wf}: " + ("fallback run succeeded" if done else "no successful run after fallback"))
    if not done: bad.append(wf)
sys.exit(1 if bad else 0)
