# agenttoolbox-monitor
Free health and safety checks for https://agenttoolbox.net (GitHub Actions). No site source, no secrets committed.

## Safety check (hourly, `.github/workflows/safety-check.yml`)
Runs at :41 every hour (outbound link scan at 00/06/12/18 UTC) on free GitHub Actions minutes (public repo).
Checks: uptime, SSL expiry > 14 days, security headers (warnings; set `strict_headers` or `fail_on_missing_headers`
in `safety/config.json` to make them failures), Google Safe Browsing (keyless Transparency Report lookup, rate-limited,
warn-only on lookup errors) plus free URLhaus/OpenPhish feeds, outbound directory links (DNS, HTTP errors after retry, cross-domain redirects, parked/for-sale
pages), page-text change detection vs `safety/baseline.json` (the git-derived "Last updated YYYY-MM-DD" FAQ date on /pricing is ignored via `text_ignore`; homepage ignores the Latest posts / The Loop `latestloopsec` block via `html_ignore` + `text_ignore` in `safety/config.json` so daily posts do not false-alert), checkout links vs allowlist, gitleaks + live JS bundle
secret scan, npm audit (site repo, needs `SITE_REPO_TOKEN`), pending community submissions, and **listed** community
game/tool URL rechecks (every 6h full scan: HTTP/DNS/hijack/parked/allowlist for games/malware; weekly content
fingerprint in `safety/listing_baseline.json` warns "re-review needed" on change, never fails).

Any failure fails the job and opens/updates one open issue labeled `safety-alert` (auto-closed when passing).
- Detect an open alert: `gh issue list -R johngee518/agenttoolbox-monitor -l safety-alert --state open --json number,title,updatedAt,url`
- After an approved deploy changes page text or checkout links: `gh workflow run safety-check.yml -R johngee518/agenttoolbox-monitor -f mode=update-baseline`
- Full run with link scan: `-f mode=full`. Test alerting: `-f mode=simulate-failure`.

Optional secrets (repo Settings > Secrets and variables > Actions):
- `SITE_REPO_TOKEN`: fine-grained token, only repo johngee518/agenttoolbox-site, Contents: Read + Issues: Read.

Host-agnostic: no Vercel-specific headers or paths are required, so a move to Cloudflare Pages needs no changes here.

## SEO check (daily, `.github/workflows/seo-daily.yml`)
Runs daily at 11:17 UTC (plus manual run) with `scripts/seo_check.py` (stdlib Python, GET/HEAD to the public site only, no secrets).
Checks host variants and http->https, robots.txt, sitemap URL statuses, titles/descriptions, canonical, headings, noindex, OG/Twitter,
JSON-LD, alt text, viewport, lang, favicon, hreflang, soft 404 and broken internal links. Any FAIL opens/updates one issue labeled
`safety-alert` + `seo-alert` ("SEO check failing: agenttoolbox.net"), closed automatically when passing. The safety-check workflow
ignores `seo-alert` issues so the two alerts never overwrite each other.
- Run now: `gh workflow run seo-daily.yml -R johngee518/agenttoolbox-monitor`

## Freshness check (daily, `.github/workflows/freshness-daily.yml`)
Runs once a day at 12:40 UTC (6:40 AM America/Chicago while CST, which is UTC-6; after mid-March this is 7:40 AM CDT) and on manual run. Stdlib Python, one GET to the public `https://agenttoolbox.net/freshness.json`. No secrets.

It flags any dataset past the window published in that document and writes the result here:

- `freshness/latest.json` on branch `main` (the file the morning daily-file routine should read)
- `freshness/YYYY-MM-DD.json` (same contents, dated)
- A workflow artifact named `freshness-report`, kept 14 days

Read it from the box (no auth needed for the raw file):

```
curl -fsSL https://raw.githubusercontent.com/johngee518/agenttoolbox-monitor/main/freshness/latest.json
```

Or:

```
gh api repos/johngee518/agenttoolbox-monitor/contents/freshness/latest.json --jq .content | base64 -d
```

If `status` is `"stale"`, put each `stale[].reason` at the **top** of `/workspace/shared/daily/YYYY-MM-DD/carl.md`, then the usual `Shipped` / `Blockers` / `Needs John` lines (max 10 lines, README format). A stale report does not fail the job and does not open a safety-alert issue. The job fails only if the live freshness document cannot be fetched or parsed.

Run now: `gh workflow run freshness-daily.yml -R johngee518/agenttoolbox-monitor`

## UX check (daily, `.github/workflows/ux-check-daily.yml`)
Runs once a day at 10:00 UTC (4:00 AM America/Chicago while CST, UTC-6; after mid-March this is 5:00 AM CDT) and on manual run. Playwright Chromium (phone 390×844 and desktop 1366×900) plus axe-core and Lighthouse. **Crawls `https://agenttoolbox.pages.dev`**, not the custom domain, so Cloudflare zone analytics, AdSense, and Amazon are not counted. User-Agent `AgentToolboxUXCheck/1.0`. Ad, analytics, Cloudflare beacon, and `amazon.*` requests are blocked; Amazon links are never clicked.

Checks every sitemap URL for non-200 responses, console errors, failed first-party requests, broken images, horizontal overflow, clipped or overlapping text, phone tap targets under 24×24 CSS px, serious/critical axe-core findings (including contrast), CLS > 0.1, LCP > 2.5s, slow loads, empty main/list states, missing nav, and unique internal-link 404s (rewritten to the Pages alias, never fetched on agenttoolbox.net). Lighthouse performance and accessibility run on home, /models, one compare page, /blog, and one post, at both widths.

Writes:

- `ux-check/latest.json` on branch `main` (the file the morning daily-file routine should read)
- `ux-check/summary.md`
- A workflow artifact named `ux-check-report`, kept 14 days

The job commits the report even when issues are found. It fails only if the script crashes, `npm audit` reports high/critical, or the report cannot be pushed. Findings go under **UX check:** in `/workspace/shared/daily/YYYY-MM-DD/carl.md`.

Run now: `gh workflow run ux-check-daily.yml -R johngee518/agenttoolbox-monitor`

## Fallback when a scheduled check is late (ensure_fresh.py)
GitHub's schedule trigger can run hours late or skip a day. The 4 AM routine runs `python3 scripts/ensure_fresh.py` (add `--check-only` to just report). For freshness-daily, ux-check-daily, tool-scan-daily and seo-daily it looks for a successful run created since 3 AM America/Chicago; if there is none it starts the workflow with workflow_dispatch and waits (default 15 min, `--wait-min N`). `--only a.yml,b.yml` limits it. Exit 1 means a check is still missing. Free: gh CLI only.
