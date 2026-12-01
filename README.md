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
