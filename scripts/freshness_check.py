#!/usr/bin/env python3
"""Daily freshness flagger for agenttoolbox.net (stdlib only, public HTTPS GET, no secrets).

Fetches https://agenttoolbox.net/freshness.json, writes freshness/latest.json (and a dated copy)
for the morning daily-file routine to read. Does not open GitHub issues. A stale dataset is
flagged in the report; the job still succeeds so it does not email on a late data refresh.
The job fails only if the freshness document cannot be fetched or parsed.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SITE = os.environ.get("SITE_URL", "https://agenttoolbox.net").rstrip("/")
URL = os.environ.get("FRESHNESS_URL", SITE + "/freshness.json")
UA = "AgentToolboxFreshnessCheck/1.0 (+https://github.com/johngee518/agenttoolbox-monitor)"


def fetch(url: str) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept": "application/json", "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=30) as res:
        if res.status != 200:
            raise SystemExit(f"freshness_check: HTTP {res.status} from {url}")
        raw = res.read().decode("utf-8")
    try:
        return json.loads(raw)
    except json.JSONDecodeError as e:
        raise SystemExit(f"freshness_check: invalid JSON from {url}: {e}") from e


def main() -> int:
    data = fetch(URL)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    generated = data.get("generatedAt") or now[:10]
    stale = data.get("stale") or []
    status = data.get("status") or ("stale" if stale else "ok")
    report = {
        "generatedAt": generated,
        "fetchedAt": now,
        "source": URL,
        "timezone": data.get("timezone") or "America/Chicago",
        "status": status,
        "stale": stale,
        "datasets": data.get("datasets") or [],
        "howToRead": {
            "raw": "https://raw.githubusercontent.com/johngee518/agenttoolbox-monitor/main/freshness/latest.json",
            "gh": "gh api repos/johngee518/agenttoolbox-monitor/contents/freshness/latest.json --jq .content | base64 -d",
            "dailyFile": "Put any stale[] reasons at the TOP of /workspace/shared/daily/YYYY-MM-DD/carl.md, then the usual Shipped / Blockers / Needs John lines.",
        },
    }
    out = ROOT / "freshness"
    out.mkdir(parents=True, exist_ok=True)
    latest = out / "latest.json"
    dated = out / f"{generated}.json"
    text = json.dumps(report, indent=2) + "\n"
    latest.write_text(text)
    dated.write_text(text)
    print(f"freshness_check: {status} ({len(stale)} stale), wrote {latest} and {dated}")
    for s in stale:
        print("  STALE:", s.get("reason") or s)
    if "GITHUB_STEP_SUMMARY" in os.environ:
        Path(os.environ["GITHUB_STEP_SUMMARY"]).write_text(
            f"## Freshness {status}\n\nGenerated {generated}. {len(stale)} stale dataset(s).\n\n"
            + ("\n".join(f"- {s.get('reason') or s}" for s in stale) or "All datasets are within their windows.")
            + "\n"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
