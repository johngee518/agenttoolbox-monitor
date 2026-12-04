#!/usr/bin/env node
/**
 * Daily UI/UX crawl of the Agent Toolbox production Pages alias.
 * Crawls https://agenttoolbox.pages.dev (not agenttoolbox.net) so zone
 * analytics and AdSense / Amazon are not polluted by the checker.
 *
 * Usage: node scripts/ux_check.mjs [--limit N]
 */
import { mkdir, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';
import AxeBuilder from '@axe-core/playwright';
import lighthouse from 'lighthouse';
import * as chromeLauncher from 'chrome-launcher';
import lighthouseDesktop from 'lighthouse/core/config/desktop-config.js';
import * as lhConstants from 'lighthouse/core/config/constants.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = join(__dirname, '..');

const UA = 'AgentToolboxUXCheck/1.0';
const CRAWL_ORIGIN = process.env.SITE_URL || 'https://agenttoolbox.pages.dev';
const CANONICAL_HOSTS = new Set(['agenttoolbox.net', 'www.agenttoolbox.net']);
const CRAWL_HOST = new URL(CRAWL_ORIGIN).hostname;
const VIEWPORTS = [
  { name: 'phone', width: 390, height: 844 },
  { name: 'desktop', width: 1366, height: 900 },
];
const CONCURRENCY = 2;
const DELAY_MS = 300;
const SLOW_DELAY_MS = 2000;
const NAV_TIMEOUT_MS = 20_000;
const SETTLE_MS = 800;
const LINK_TIMEOUT_MS = 12_000;
const JOB_BUDGET_MS = 17 * 60 * 1000; // leave ~3 min for commit / artifact
const TAP_MIN = 24;
const CLS_LIMIT = 0.1;
const LCP_LIMIT_MS = 2500;
const SLOW_LOAD_MS = 4000;

const BLOCK_HOST_SUBSTR = [
  'googlesyndication',
  'doubleclick',
  'adservice',
  'google-analytics',
  'cloudflareinsights',
  'amazon-adsystem',
  'ssl-images-amazon',
  'media-amazon',
];

const LH_BLOCKED = [
  '*googlesyndication*',
  '*doubleclick*',
  '*adservice*',
  '*google-analytics*',
  '*cloudflareinsights*',
  '*amazon-adsystem*',
  '*ssl-images-amazon*',
  '*media-amazon*',
  '*://amazon.*/*',
  '*://*.amazon.*/*',
  '*://amzn.to/*',
];

function todayCT() {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'America/Chicago',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(new Date());
}

function parseArgs(argv) {
  const out = { limit: Infinity };
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--limit') out.limit = Number(argv[++i]);
  }
  return out;
}

function hostOf(url) {
  try {
    return new URL(url).hostname.toLowerCase();
  } catch {
    return '';
  }
}

function shouldBlock(url) {
  const host = hostOf(url);
  if (!host) return false;
  if (BLOCK_HOST_SUBSTR.some((p) => host.includes(p))) return true;
  if (/(^|\.)amazon\./.test(host)) return true;
  if (host === 'amzn.to' || host.endsWith('.amzn.to')) return true;
  return false;
}

function isInternalHost(host) {
  return host === CRAWL_HOST || CANONICAL_HOSTS.has(host);
}

function toCrawlUrl(raw) {
  const u = new URL(raw, CRAWL_ORIGIN);
  if (CANONICAL_HOSTS.has(u.hostname)) u.hostname = CRAWL_HOST;
  u.hash = '';
  return u.toString();
}

function canonicalPath(raw) {
  try {
    const u = new URL(raw, CRAWL_ORIGIN);
    return `${u.pathname}${u.search}` || '/';
  } catch {
    return raw;
  }
}

function isFirstParty(url) {
  return isInternalHost(hostOf(url));
}

async function fetchSitemapUrls(limit) {
  const sitemapUrl = new URL('/sitemap.xml', CRAWL_ORIGIN).toString();
  const res = await fetch(sitemapUrl, {
    headers: { 'User-Agent': UA, Accept: 'application/xml,text/xml,*/*' },
    redirect: 'manual',
  });
  if (res.status >= 300 && res.status < 400) {
    const loc = res.headers.get('location') || '';
    throw new Error(`sitemap.xml redirected (${res.status}) to ${loc}`);
  }
  if (!res.ok) throw new Error(`sitemap.xml HTTP ${res.status}`);
  const xml = await res.text();
  const locs = [...xml.matchAll(/<loc>\s*([^<\s]+)\s*<\/loc>/gi)].map((m) => m[1].trim());
  const urls = [];
  const seen = new Set();
  for (const loc of locs) {
    const crawl = toCrawlUrl(loc);
    if (seen.has(crawl)) continue;
    seen.add(crawl);
    urls.push(crawl);
    if (urls.length >= limit) break;
  }
  return urls;
}

function pickLighthouseTargets(urls) {
  const byPath = new Map(urls.map((u) => [new URL(u).pathname.replace(/\/$/, '') || '/', u]));
  const get = (path) => byPath.get(path) || new URL(path, CRAWL_ORIGIN).toString();
  const compare = urls.find((u) => /^\/compare\/.+/.test(new URL(u).pathname)) || get('/compare');
  const post = urls.find((u) => {
    const p = new URL(u).pathname;
    return /^\/blog\/(?!category\/)[^/]+/.test(p);
  }) || get('/blog');
  return [
    { label: 'home', url: get('/') },
    { label: 'models', url: get('/models') },
    { label: 'compare', url: compare },
    { label: 'blog', url: get('/blog') },
    { label: 'post', url: post },
  ];
}

function inPageChecksSource() {
  // The function below is stringified via evaluate; keep it self-contained.
  return function inPageChecks(params) {
    const { tapMin, crawlHost, canonicalHosts, clsLimit, lcpLimitMs, slowLoadMs } = params;
    const canonical = new Set(canonicalHosts);
    const isInternalHost = (host) => host === crawlHost || canonical.has(host);
    const issues = [];
    const vw = window.innerWidth;
    const vh = window.innerHeight;

    const hiddenByAncestor = (el) => {
      let node = el;
      while (node && node.nodeType === 1 && node !== document.documentElement) {
        if (node.getAttribute('aria-hidden') === 'true') return true;
        if (node.hasAttribute('hidden') || node.inert) return true;
        if (node.classList.contains('sr-only') || node.classList.contains('mmenu') && !node.classList.contains('open')) return true;
        const st = getComputedStyle(node);
        if (st.display === 'none' || st.visibility === 'hidden' || Number(st.opacity) === 0) return true;
        if (st.clip && st.clip !== 'auto' && st.clip.includes('rect(0')) return true;
        node = node.parentElement;
      }
      return false;
    };
    const visible = (el) => {
      if (!el || !(el instanceof Element)) return false;
      if (hiddenByAncestor(el)) return false;
      const r = el.getBoundingClientRect();
      if (r.width === 0 && r.height === 0) return false;
      return true;
    };

    const cssPath = (el) => {
      if (!el || !el.tagName) return '';
      const parts = [];
      let node = el;
      for (let i = 0; i < 5 && node && node.nodeType === 1 && node !== document.body; i++) {
        let p = node.tagName.toLowerCase();
        if (node.id) {
          parts.unshift(`${p}#${CSS.escape(node.id)}`);
          break;
        }
        if (node.classList.length) p += '.' + [...node.classList].slice(0, 2).map((c) => CSS.escape(c)).join('.');
        const parent = node.parentElement;
        if (parent) {
          const same = [...parent.children].filter((c) => c.tagName === node.tagName);
          if (same.length > 1) p += `:nth-of-type(${same.indexOf(node) + 1})`;
        }
        parts.unshift(p);
        node = parent;
      }
      return parts.join(' > ');
    };

    const textOf = (el) => (el.innerText || '').replace(/\s+/g, ' ').trim();

    for (const img of document.images) {
      if (!visible(img)) continue;
      const src = img.currentSrc || img.src;
      if (!src || src.startsWith('data:')) continue;
      if (img.complete && img.naturalWidth === 0) {
        issues.push({
          type: 'broken-image',
          severity: 'high',
          detail: `Image failed to load: ${src.slice(0, 180)}`,
          selector: cssPath(img),
        });
      }
    }

    const scrollW = Math.max(
      document.documentElement.scrollWidth,
      document.body ? document.body.scrollWidth : 0,
    );
    if (scrollW > vw + 2) {
      const offenders = [];
      let onlyAutoScroll = true;
      for (const el of document.querySelectorAll('body *')) {
        if (!visible(el)) continue;
        const r = el.getBoundingClientRect();
        if (r.left < -80) continue; // off-screen honeypots
        if (r.right > vw + 2) {
          const st = getComputedStyle(el);
          const parentScroll = el.parentElement && ['auto', 'scroll'].includes(getComputedStyle(el.parentElement).overflowX);
          if (!parentScroll && st.overflowX !== 'auto' && st.overflowX !== 'scroll') onlyAutoScroll = false;
          const sel = cssPath(el);
          if (sel) offenders.push(`${sel} (right=${Math.round(r.right)}, width=${Math.round(r.width)})`);
          if (offenders.length >= 8) break;
        }
      }
      if (!onlyAutoScroll && offenders.length) {
        issues.push({
          type: 'overflow',
          severity: 'medium',
          detail: `Horizontal overflow: scrollWidth ${scrollW}px > viewport ${vw}px. Offenders: ${offenders.slice(0, 5).join('; ')}`,
          selector: offenders[0] ? offenders[0].split(' (')[0] : 'html',
        });
      }
    }

    let clipped = 0;
    for (const el of document.querySelectorAll('body *')) {
      if (!visible(el)) continue;
      const st = getComputedStyle(el);
      const hiddenX = ['hidden', 'clip'].includes(st.overflowX);
      const hiddenY = ['hidden', 'clip'].includes(st.overflowY);
      if (!hiddenX && !hiddenY) continue;
      if (!textOf(el)) continue;
      const clipX = hiddenX && el.scrollWidth > el.clientWidth + 2;
      const clipY = hiddenY && el.scrollHeight > el.clientHeight + 2;
      if (!clipX && !clipY) continue;
      if (clipX && !clipY && st.textOverflow === 'ellipsis') continue;
      if (st.webkitLineClamp && st.webkitLineClamp !== 'none') continue;
      if (el.clientWidth <= 2 && el.clientHeight <= 2) continue;
      if (el.closest('script, style, svg, noscript, .sr-only')) continue;
      issues.push({
        type: 'clipped-text',
        severity: 'medium',
        detail: `overflow hidden clips text (${clipX ? 'x' : ''}${clipX && clipY ? '+' : ''}${clipY ? 'y' : ''}: scroll ${el.scrollWidth}x${el.scrollHeight} vs client ${el.clientWidth}x${el.clientHeight})`,
        selector: cssPath(el),
      });
      if (++clipped >= 8) break;
    }

    const textEls = [];
    for (const el of document.querySelectorAll(
      'p, h1, h2, h3, h4, h5, h6, li, td, th, label, figcaption, a, button, span, dt, dd',
    )) {
      if (!visible(el)) continue;
      const t = textOf(el);
      if (t.length < 2) continue;
      const st = getComputedStyle(el);
      if (st.position === 'fixed' || st.position === 'sticky') continue;
      const rects = [...el.getClientRects()].filter((r) => r.width >= 8 && r.height >= 8 && r.bottom >= 0 && r.top <= vh && r.right >= 0 && r.left <= vw);
      if (!rects.length) continue;
      textEls.push({ el, rects });
    }
    const overlapArea = (aa, bb) => {
      let area = 0;
      for (const a of aa) {
        for (const b of bb) {
          const x = Math.max(0, Math.min(a.right, b.right) - Math.max(a.left, b.left));
          const y = Math.max(0, Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top));
          area += x * y;
        }
      }
      return area;
    };
    let overlaps = 0;
    for (let i = 0; i < textEls.length && overlaps < 8; i++) {
      for (let j = i + 1; j < textEls.length && overlaps < 8; j++) {
        const a = textEls[i];
        const b = textEls[j];
        if (a.el.contains(b.el) || b.el.contains(a.el)) continue;
        const area = overlapArea(a.rects, b.rects);
        if (area < 24) continue;
        const smaller = Math.min(
          a.rects.reduce((s, r) => s + r.width * r.height, 0),
          b.rects.reduce((s, r) => s + r.width * r.height, 0),
        );
        if (smaller > 0 && area / smaller < 0.25) continue;
        issues.push({
          type: 'overlap',
          severity: 'high',
          detail: `Text boxes overlap by ${Math.round(area)}px²`,
          selector: `${cssPath(a.el)} ∩ ${cssPath(b.el)}`,
        });
        overlaps++;
      }
    }

    const isPhone = vw <= 500;
    if (isPhone) {
      const tapSel = 'a, button, input, select, textarea, [role="button"], [role="link"], summary';
      let tapCount = 0;
      for (const el of document.querySelectorAll(tapSel)) {
        if (!visible(el)) continue;
        if (el.getAttribute('aria-hidden') === 'true') continue;
        const r = el.getBoundingClientRect();
        if (r.width <= 0 || r.height <= 0) continue;
        // WCAG 2.5.8: inline links in a sentence are exempt; flag standalone controls only.
        const inSentence = el.closest('p, .lead, .dnote, .affnote, .bbody li, .prose p, .aeo-q p, .facts p');
        const standalone = el.closest('nav, header, footer, .btoc, .bcats, .eyebrow, .footcols, .relatedloophd, .latestloophd, .mmenu, .cats');
        if (inSentence && !standalone && el.tagName === 'A') continue;
        if (r.width < tapMin || r.height < tapMin) {
          issues.push({
            type: 'tap-target',
            severity: 'medium',
            detail: `Tap target ${Math.round(r.width)}×${Math.round(r.height)} CSS px (min ${tapMin})`,
            selector: cssPath(el),
          });
          if (++tapCount >= 15) break;
        }
      }
    }

    const main = document.querySelector('main, [role="main"]') || document.body;
    const mainText = textOf(main);
    if (mainText.length < 20) {
      issues.push({
        type: 'empty-state',
        severity: 'medium',
        detail: `Main area has no meaningful text (${mainText.length} chars)`,
        selector: cssPath(main),
      });
    } else {
      for (const list of main.querySelectorAll('ul, ol, table')) {
        if (!visible(list)) continue;
        const items = list.matches('table')
          ? list.querySelectorAll('tbody tr, tr')
          : list.querySelectorAll(':scope > li');
        const hasText = [...items].some((it) => textOf(it).length > 0);
        if (items.length === 0 || !hasText) {
          const hint = (list.getAttribute('class') || '') + (list.getAttribute('id') || '');
          const prev = list.previousElementSibling ? textOf(list.previousElementSibling) : '';
          const looksLikeResults = /result|list|grid|cards|feed|items|posts|models|tools|games/i.test(hint)
            || /result|no |empty|latest|models|tools/i.test(prev);
          if (looksLikeResults) {
            issues.push({
              type: 'empty-state',
              severity: 'medium',
              detail: `Visible ${list.tagName.toLowerCase()} in main appears empty`,
              selector: cssPath(list),
            });
          }
        }
      }
    }

    const nav = document.querySelector('header nav, nav[aria-label], header [role="navigation"], nav, header');
    if (!nav || !visible(nav)) {
      issues.push({
        type: 'nav',
        severity: 'high',
        detail: 'Primary navigation is missing or not visible',
        selector: 'header nav',
      });
    } else {
      const links = [...nav.querySelectorAll('a[href]')].filter(visible);
      if (links.length === 0) {
        issues.push({
          type: 'nav',
          severity: 'high',
          detail: 'Primary navigation has no visible links',
          selector: cssPath(nav),
        });
      }
    }

    const hrefs = new Set();
    for (const a of document.querySelectorAll('a[href]')) {
      const href = a.getAttribute('href');
      if (!href || href.startsWith('mailto:') || href.startsWith('tel:') || href.startsWith('javascript:')) continue;
      let abs;
      try {
        abs = new URL(href, location.href);
      } catch {
        continue;
      }
      if (abs.protocol !== 'http:' && abs.protocol !== 'https:') continue;
      const host = abs.hostname.toLowerCase();
      if (/(^|\.)amazon\./.test(host) || host === 'amzn.to' || host.includes('amazon-adsystem')) continue;
      if (!isInternalHost(host)) continue;
      abs.hash = '';
      hrefs.add(abs.toString());
    }

    const navs = performance.getEntriesByType('navigation');
    const navTiming = navs[0] || null;
    const loadMs = navTiming ? Math.round(navTiming.duration) : null;

    let cls = 0;
    for (const e of performance.getEntriesByType('layout-shift')) {
      if (!e.hadRecentInput) cls += e.value;
    }
    const lcpEntries = performance.getEntriesByType('largest-contentful-paint');
    const lcp = lcpEntries.length ? lcpEntries[lcpEntries.length - 1].startTime : null;

    if (cls > clsLimit) {
      issues.push({
        type: 'cls',
        severity: 'medium',
        detail: `CLS ${cls.toFixed(3)} exceeds ${clsLimit}`,
        selector: 'html',
      });
    }
    if (lcp != null && lcp > lcpLimitMs) {
      issues.push({
        type: 'lcp',
        severity: 'medium',
        detail: `LCP ${Math.round(lcp)}ms exceeds ${lcpLimitMs}ms`,
        selector: 'html',
      });
    }
    if (loadMs != null && loadMs > slowLoadMs) {
      issues.push({
        type: 'slow-load',
        severity: 'low',
        detail: `Load event ${loadMs}ms exceeds ${slowLoadMs}ms`,
        selector: 'html',
      });
    }

    return { issues, internalHrefs: [...hrefs], cls, lcp, loadMs };
  };
}

function paceFactory(state) {
  return async function pace() {
    const gap = state.slowMode ? SLOW_DELAY_MS : DELAY_MS;
    const now = Date.now();
    const wait = state.nextStart - now;
    state.nextStart = Math.max(now, state.nextStart) + gap;
    if (wait > 0) await new Promise((r) => setTimeout(r, wait));
  };
}

function redirectedToCanonical(response, finalUrl) {
  try {
    if (CANONICAL_HOSTS.has(new URL(finalUrl).hostname)) return true;
  } catch {
    /* ignore */
  }
  let req = response?.request();
  while (req) {
    const u = req.url();
    if (CANONICAL_HOSTS.has(hostOf(u))) return true;
    req = req.redirectedFrom();
  }
  return false;
}

async function auditOnePage(page, url, viewport, state, issues, hrefs) {
  const consoleErrors = [];
  const failed = [];
  const badResponses = [];

  const onConsole = (msg) => {
    if (msg.type() === 'error') consoleErrors.push(msg.text().slice(0, 300));
  };
  const onFailed = (req) => {
    if (shouldBlock(req.url())) return;
    failed.push({ url: req.url(), error: req.failure()?.errorText || 'failed' });
  };
  const onResp = (res) => {
    const u = res.url();
    if (shouldBlock(u) || !isFirstParty(u)) return;
    const s = res.status();
    if (s >= 400) badResponses.push({ url: u, status: s });
  };
  page.on('console', onConsole);
  page.on('requestfailed', onFailed);
  page.on('response', onResp);

  try {
    await page.setViewportSize({ width: viewport.width, height: viewport.height });
    let response;
    try {
      response = await page.goto(url, { waitUntil: 'load', timeout: NAV_TIMEOUT_MS });
    } catch (err) {
      issues.push({
        severity: 'high',
        type: 'http-status',
        url,
        viewport: viewport.name,
        detail: `Navigation failed: ${err.message}`,
        selector: '',
      });
      return;
    }

    if (redirectedToCanonical(response, page.url())) {
      state.slowMode = true;
      state.redirectedToCanonical = true;
      issues.push({
        severity: 'medium',
        type: 'redirect-to-canonical',
        url,
        viewport: viewport.name,
        detail: `pages.dev redirected to ${page.url()} (crawling slowed to avoid zone analytics)`,
        selector: '',
      });
    }

    const status = response?.status() ?? 0;
    if (status !== 200) {
      issues.push({
        severity: 'high',
        type: 'http-status',
        url,
        viewport: viewport.name,
        detail: `HTTP ${status}`,
        selector: '',
      });
    }

    await new Promise((r) => setTimeout(r, SETTLE_MS));

    const pageIssues = await page.evaluate(inPageChecksSource(), {
      tapMin: TAP_MIN,
      crawlHost: CRAWL_HOST,
      canonicalHosts: [...CANONICAL_HOSTS],
      clsLimit: CLS_LIMIT,
      lcpLimitMs: LCP_LIMIT_MS,
      slowLoadMs: SLOW_LOAD_MS,
    });

    for (const issue of pageIssues.issues) {
      issues.push({
        severity: issue.severity,
        type: issue.type,
        url,
        viewport: viewport.name,
        detail: issue.detail,
        selector: issue.selector || '',
      });
    }
    for (const href of pageIssues.internalHrefs) hrefs.add(href);

    try {
      const axe = await new AxeBuilder({ page }).analyze();
      for (const v of axe.violations || []) {
        if (v.impact !== 'serious' && v.impact !== 'critical') continue;
        const first = (v.nodes || [])[0];
        const selectors = (v.nodes || []).slice(0, 3).map((n) => (n.target || []).join(' ')).filter(Boolean);
        issues.push({
          severity: v.impact === 'critical' ? 'high' : 'medium',
          type: v.id === 'color-contrast' ? 'contrast' : `axe-${v.id}`,
          url,
          viewport: viewport.name,
          detail: `${v.help} (${v.nodes.length} node${v.nodes.length === 1 ? '' : 's'}): ${selectors.join('; ')}`,
          selector: (first?.target || []).join(' ') || '',
        });
      }
    } catch (err) {
      issues.push({
        severity: 'low',
        type: 'axe-error',
        url,
        viewport: viewport.name,
        detail: `axe-core failed: ${err.message}`,
        selector: '',
      });
    }

    const uniqueConsole = [...new Set(consoleErrors)].slice(0, 5);
    for (const text of uniqueConsole) {
      if (/Failed to load resource: net::ERR_FAILED/i.test(text)) continue;
      if (/Failed to load resource/i.test(text) && /amazon|googlesyndication|doubleclick|adservice|google-analytics|cloudflareinsights/i.test(text)) {
        continue;
      }
      issues.push({
        severity: 'medium',
        type: 'console-error',
        url,
        viewport: viewport.name,
        detail: text,
        selector: '',
      });
    }

    const seenFail = new Set();
    for (const f of failed) {
      if (!isFirstParty(f.url)) continue;
      const key = `${f.url}|${f.error}`;
      if (seenFail.has(key)) continue;
      seenFail.add(key);
      issues.push({
        severity: 'medium',
        type: 'failed-request',
        url,
        viewport: viewport.name,
        detail: `${f.error}: ${f.url}`,
        selector: '',
      });
    }
    for (const b of badResponses) {
      if (b.url.split('?')[0] === url.split('?')[0] && b.status === status) continue;
      issues.push({
        severity: b.status >= 500 ? 'high' : 'medium',
        type: 'failed-request',
        url,
        viewport: viewport.name,
        detail: `HTTP ${b.status}: ${b.url}`,
        selector: '',
      });
    }
  } finally {
    page.off('console', onConsole);
    page.off('requestfailed', onFailed);
    page.off('response', onResp);
  }
}

async function checkInternalLinks(hrefs, issues, deadline, pace) {
  const list = [...hrefs].map(toCrawlUrl);
  const unique = [...new Set(list)];
  let i = 0;
  async function worker() {
    while (i < unique.length) {
      if (Date.now() > deadline) break;
      const url = unique[i++];
      await pace();
      try {
        let res = await fetch(url, {
          method: 'HEAD',
          headers: { 'User-Agent': UA },
          redirect: 'manual',
          signal: AbortSignal.timeout(LINK_TIMEOUT_MS),
        });
        if (res.status === 405 || res.status === 501 || res.status === 404) {
          res = await fetch(url, {
            method: 'GET',
            headers: { 'User-Agent': UA },
            redirect: 'manual',
            signal: AbortSignal.timeout(LINK_TIMEOUT_MS),
          });
        }
        let status = res.status;
        // Follow one hop on the crawl host only (never onto the canonical domain).
        if (status >= 300 && status < 400) {
          const loc = res.headers.get('location');
          if (loc) {
            const next = toCrawlUrl(new URL(loc, url).toString());
            if (CANONICAL_HOSTS.has(hostOf(new URL(loc, url).toString()))) {
              issues.push({
                severity: 'medium',
                type: 'redirect-to-canonical',
                url,
                viewport: 'link',
                detail: `Internal link redirected to canonical host: ${loc}`,
                selector: 'a[href]',
              });
            } else if (hostOf(next) === CRAWL_HOST) {
              const res2 = await fetch(next, {
                method: 'GET',
                headers: { 'User-Agent': UA },
                redirect: 'manual',
                signal: AbortSignal.timeout(LINK_TIMEOUT_MS),
              });
              status = res2.status;
            }
          }
        }
        if (status === 404 || status === 410) {
          issues.push({
            severity: 'high',
            type: 'internal-404',
            url,
            viewport: 'link',
            detail: `Internal link returned HTTP ${status}`,
            selector: 'a[href]',
          });
        } else if (status >= 400) {
          issues.push({
            severity: 'medium',
            type: 'internal-404',
            url,
            viewport: 'link',
            detail: `Internal link returned HTTP ${status}`,
            selector: 'a[href]',
          });
        }
      } catch (err) {
        issues.push({
          severity: 'medium',
          type: 'internal-404',
          url,
          viewport: 'link',
          detail: `Internal link check failed: ${err.message}`,
          selector: 'a[href]',
        });
      }
    }
  }
  await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  return unique.length;
}

async function runLighthouse(targets, issues, deadline) {
  const results = [];
  const chromePath = chromium.executablePath();
  let chrome;
  try {
    chrome = await chromeLauncher.launch({
      chromePath,
      chromeFlags: ['--headless=new', '--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'],
    });
  } catch (err) {
    issues.push({
      severity: 'low',
      type: 'lighthouse-error',
      url: CRAWL_ORIGIN,
      viewport: 'lighthouse',
      detail: `Failed to launch Chrome for Lighthouse: ${err.message}`,
      selector: '',
    });
    return results;
  }

  try {
    for (const target of targets) {
      for (const form of ['phone', 'desktop']) {
        if (Date.now() > deadline) {
          issues.push({
            severity: 'low',
            type: 'lighthouse-error',
            url: target.url,
            viewport: form,
            detail: 'Skipped Lighthouse (run time budget)',
            selector: '',
          });
          continue;
        }
        const flags = {
          port: chrome.port,
          output: 'json',
          logLevel: 'error',
          onlyCategories: ['performance', 'accessibility'],
          blockedUrlPatterns: LH_BLOCKED,
          extraHeaders: { 'User-Agent': UA },
        };
        if (form === 'desktop') {
          flags.formFactor = 'desktop';
          flags.throttling = lhConstants.throttling.desktopDense4G;
          flags.screenEmulation = {
            ...lhConstants.screenEmulationMetrics.desktop,
            width: 1366,
            height: 900,
          };
          flags.emulatedUserAgent = `${lhConstants.userAgents.desktop} ${UA}`;
        } else {
          flags.formFactor = 'mobile';
          flags.throttling = lhConstants.throttling.mobileSlow4G;
          flags.screenEmulation = {
            ...lhConstants.screenEmulationMetrics.mobile,
            width: 390,
            height: 844,
          };
          flags.emulatedUserAgent = `${lhConstants.userAgents.mobile} ${UA}`;
        }
        try {
          const config = form === 'desktop' ? lighthouseDesktop : undefined;
          const result = await lighthouse(target.url, flags, config);
          const cats = result?.lhr?.categories || {};
          const perf = cats.performance ? Math.round(cats.performance.score * 100) : null;
          const a11y = cats.accessibility ? Math.round(cats.accessibility.score * 100) : null;
          results.push({ url: target.url, form, perf, a11y, template: target.label });
          if (perf != null && perf < 50) {
            issues.push({
              severity: 'medium',
              type: 'lighthouse-perf',
              url: target.url,
              viewport: form,
              detail: `Lighthouse performance ${perf} on ${target.label}`,
              selector: '',
            });
          }
          if (a11y != null && a11y < 90) {
            issues.push({
              severity: 'medium',
              type: 'lighthouse-a11y',
              url: target.url,
              viewport: form,
              detail: `Lighthouse accessibility ${a11y} on ${target.label}`,
              selector: '',
            });
          }
        } catch (err) {
          issues.push({
            severity: 'low',
            type: 'lighthouse-error',
            url: target.url,
            viewport: form,
            detail: `Lighthouse failed: ${err.message}`,
            selector: '',
          });
          results.push({ url: target.url, form, perf: null, a11y: null, template: target.label });
        }
      }
    }
  } finally {
    try {
      await chrome.kill();
    } catch {
      /* ignore */
    }
  }
  return results;
}

function summarize(report) {
  const counts = { high: 0, medium: 0, low: 0 };
  const byType = {};
  for (const i of report.issues) {
    counts[i.severity] = (counts[i.severity] || 0) + 1;
    byType[i.type] = (byType[i.type] || 0) + 1;
  }
  const typeLine = Object.entries(byType)
    .sort((a, b) => b[1] - a[1])
    .map(([t, n]) => `${t} ${n}`)
    .join(', ');
  const lhLines = (report.lighthouse || [])
    .map((r) => `- ${r.form} ${r.template || r.url}: perf ${r.perf ?? '—'}, a11y ${r.a11y ?? '—'}`)
    .join('\n');
  const runId = process.env.GITHUB_RUN_ID;
  const runUrl = runId
    ? `${process.env.GITHUB_SERVER_URL}/${process.env.GITHUB_REPOSITORY}/actions/runs/${runId}`
    : '';
  const top = report.issues
    .filter((i) => i.severity === 'high')
    .slice(0, 15)
    .map((i) => `- [${i.type}] ${canonicalPath(i.url)} (${i.viewport}): ${i.detail}`)
    .join('\n');
  return [
    `# UX check ${report.date}`,
    '',
    `- Status: ${report.status}`,
    `- Pages crawled: ${report.pagesCrawled}`,
    `- Issues: ${counts.high} high, ${counts.medium} medium, ${counts.low} low`,
    `- By type: ${typeLine || 'none'}`,
    `- Redirect to canonical: ${report.redirectedToCanonical ? 'yes (slow mode)' : 'no'}`,
    `- Truncated: ${report.truncated ? 'yes' : 'no'}`,
    runUrl ? `- Run: ${runUrl}` : '',
    '',
    '## Lighthouse',
    lhLines || '_none_',
    '',
    '## High issues',
    top || '_none_',
    '',
  ]
    .filter((line) => line !== '')
    .join('\n') + '\n';
}

async function main() {
  const args = parseArgs(process.argv.slice(2));
  const started = Date.now();
  const deadline = started + JOB_BUDGET_MS;
  const issues = [];
  const hrefs = new Set();
  const state = { slowMode: false, redirectedToCanonical: false, nextStart: 0 };
  const pace = paceFactory(state);
  let truncated = false;
  let pagesCrawled = 0;
  let linksChecked = 0;
  let lighthouseResults = [];

  const urls = await fetchSitemapUrls(args.limit);
  const jobs = [];
  for (const url of urls) {
    for (const viewport of VIEWPORTS) jobs.push({ url, viewport });
  }

  const browser = await chromium.launch({
    headless: true,
    args: ['--no-sandbox', '--disable-dev-shm-usage', '--disable-gpu'],
  });

  try {
    let jobIndex = 0;
    async function worker() {
      const context = await browser.newContext({
        userAgent: UA,
        extraHTTPHeaders: { 'User-Agent': UA },
        locale: 'en-US',
      });
      await context.route('**/*', (route) => {
        if (shouldBlock(route.request().url())) return route.abort();
        return route.continue();
      });
      const page = await context.newPage();
      try {
        while (jobIndex < jobs.length) {
          if (Date.now() > deadline) {
            truncated = true;
            break;
          }
          const job = jobs[jobIndex++];
          await pace();
          await auditOnePage(page, job.url, job.viewport, state, issues, hrefs);
          if (job.viewport.name === 'desktop') pagesCrawled += 1;
        }
      } finally {
        await context.close();
      }
    }
    await Promise.all(Array.from({ length: CONCURRENCY }, worker));
  } finally {
    await browser.close();
  }

  if (!truncated && Date.now() < deadline) {
    linksChecked = await checkInternalLinks(hrefs, issues, deadline, pace);
  } else if (Date.now() > deadline) {
    truncated = true;
  }

  if (Date.now() < deadline) {
    lighthouseResults = await runLighthouse(pickLighthouseTargets(urls), issues, deadline);
  } else {
    truncated = true;
  }

  const hasHighOrMedium = issues.some((i) => i.severity === 'high' || i.severity === 'medium');
  const status = truncated ? 'incomplete' : hasHighOrMedium ? 'issues' : 'ok';

  const report = {
    date: todayCT(),
    status,
    pagesCrawled,
    issues,
    lighthouse: lighthouseResults.map(({ url, form, perf, a11y }) => ({ url, form, perf, a11y })),
    redirectedToCanonical: state.redirectedToCanonical,
    truncated,
    linksChecked,
    generatedAt: new Date().toISOString(),
    durationMs: Date.now() - started,
  };

  const outDir = join(ROOT, 'ux-check');
  await mkdir(outDir, { recursive: true });
  await writeFile(join(outDir, 'latest.json'), JSON.stringify(report, null, 2) + '\n');
  await writeFile(join(outDir, 'summary.md'), summarize(report));

  console.log(`UX check ${report.date} status=${status} pages=${pagesCrawled} issues=${issues.length} links=${linksChecked} ${Math.round(report.durationMs / 1000)}s${truncated ? ' TRUNCATED' : ''}`);
  if (state.redirectedToCanonical) {
    console.log('WARNING: pages.dev redirected to agenttoolbox.net; remaining requests were slowed.');
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
