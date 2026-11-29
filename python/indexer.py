#!/usr/bin/env python3
"""URL Indexing Tool - Python indexer (runs on GitHub Actions, free, no server).

What it does:
  Reads python/urls.txt (plus EXTRA_URLS from a manual run), checks each page
  is live and indexable, then fires the same discovery signals as the web tool,
  server-side: WebSub, Twingly, Ping-o-matic, Archive.org Save Page Now,
  Mass Ping (18 endpoints) and, when secrets are configured, IndexNow,
  Bing SubmitUrlBatch and the Google Indexing API.

What it does NOT do:
  It cannot force Google to index anything. A signal "sent" means the ping
  left this server; Google still decides. The Google Indexing API only accepts
  URLs on properties the service account owns in Search Console, otherwise it
  returns HTTP 403 (logged honestly, never faked). Results are written to
  python/results.json and python/results.csv, committed back to this repo.

Secrets (all optional, repo Settings -> Secrets and variables -> Actions):
  GOOGLE_SERVICE_ACCOUNT_JSON - service-account JSON (Google Indexing API)
  BING_API_KEY                - Bing Webmaster API key (SubmitUrlBatch)
  INDEXNOW_KEY                - IndexNow key (only works for domains that
                                host the key file; random backlinks skip it)
Without a secret the step is logged as "skipped" with the reason.
"""

import csv
import json
import os
import re
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from urllib.parse import quote, urlparse
from urllib.robotparser import RobotFileParser

import requests

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
URLS_FILE = os.path.join(BASE_DIR, "urls.txt")
STATE_FILE = os.path.join(BASE_DIR, "results.json")
CSV_FILE = os.path.join(BASE_DIR, "results.csv")

DEDUPE_HOURS = 24  # do not resubmit a URL submitted within this window
PAGE_TIMEOUT = 15
SIGNAL_TIMEOUT = 10
ARCHIVE_TIMEOUT = 30
MASS_PING_TIMEOUT = 8

UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)

# Mass Ping endpoints, same curated list as the web tool (OmniSEO toolkit,
# MIT; the full ~2,500 list is NOT used, most of it is dead/spammy).
MASS_PING = [
    ("archive.is", "https://archive.is/submit/?url={url}"),
    ("Bing Search", "https://www.bing.com/search?q={url}"),
    ("Yandex Search", "https://yandex.com/search/?text={url}"),
    ("DuckDuckGo", "https://duckduckgo.com/html/?q={url}"),
    ("Hypestat", "https://hypestat.com/info/{host}"),
    ("BuiltWith", "https://builtwith.com/{host}"),
    ("Whois.com", "https://www.whois.com/whois/{host}"),
    ("DomainTools Whois", "https://whois.domaintools.com/{host}"),
    ("SiteChecker", "https://sitechecker.pro/{host}"),
    ("SpyOnWeb", "https://www.spyonweb.com/{host}"),
    ("SimilarSiteSearch", "https://www.similarsitesearch.com/site/{host}"),
    ("SimilarWeb", "https://www.similarweb.com/website/{host}/"),
    ("URLVoid", "https://www.urlvoid.com/scan/{host}/"),
    ("Wappalyzer", "https://www.wappalyzer.com/lookup/{host}"),
    ("Netcraft Site Report", "https://sitereport.netcraft.com/?url={url}"),
    ("SecurityHeaders", "https://securityheaders.com/?q={url}&followRedirects=on"),
    ("SSL Labs", "https://www.ssllabs.com/ssltest/analyze.html?d={host}"),
    ("Google Transparency Report",
     "https://transparencyreport.google.com/safe-browsing/search?url={url}"),
]

INDEXNOW_ENDPOINTS = [
    "https://www.bing.com/indexnow",
    "https://api.indexnow.org/indexnow",
]


def now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def log(msg):
    print(f"[{datetime.now(timezone.utc).strftime('%H:%M:%S')}] {msg}", flush=True)


# ---------------------------------------------------------------- URLs/state

def load_urls():
    urls = []
    if os.path.exists(URLS_FILE):
        with open(URLS_FILE, encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith("#"):
                    urls.append(line)
    extra = os.environ.get("EXTRA_URLS", "")
    for line in extra.replace(",", "\n").splitlines():
        line = line.strip()
        if line and line not in urls:
            urls.append(line)
    # normalise: keep order, drop duplicates
    seen, out = set(), []
    for u in urls:
        if not u.startswith("http"):
            u = "https://" + u
        if u not in seen:
            seen.add(u)
            out.append(u)
    return out


def load_state():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            return {}
    return {}


def save_state(state):
    with open(STATE_FILE, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)


# ---------------------------------------------------------------- page check

def page_check(url):
    """Live / indexable / robots check. Hard reject only on a real 404, 410,
    500, confirmed noindex or robots disallow. A fetch failure is a soft
    warning (some hosts block server requests); the URL is submitted anyway,
    exactly like the web tool's v13.1 filter fix."""
    host = urlparse(url).hostname or ""
    try:
        r = requests.get(url, headers={"User-Agent": UA},
                         timeout=PAGE_TIMEOUT, allow_redirects=True)
        if r.status_code in (404, 410):
            return False, f"HTTP {r.status_code} (page does not exist)"
        if r.status_code >= 500:
            return False, f"HTTP {r.status_code} (server error)"
        if r.status_code >= 400:
            return False, f"HTTP {r.status_code}"
        body = r.text[:20000].lower()
        if re.search(r'<meta[^>]+name=["\']robots["\'][^>]+content=["\'][^"\']*noindex',
                     body):
            return False, "meta robots noindex found"
        xrobots = r.headers.get("X-Robots-Tag", "")
        if "noindex" in xrobots.lower():
            return False, "X-Robots-Tag noindex found"
        try:
            rp = RobotFileParser()
            rp.set_url(f"https://{host}/robots.txt")
            rp.read()
            if not rp.can_fetch("*", url):
                return False, "robots.txt disallows this URL"
        except Exception:
            pass  # robots.txt unreadable: do not block on it
        return True, f"Live HTTP {r.status_code}, indexable, robots allows"
    except requests.RequestException as e:
        return True, (
            "could not verify from server "
            f"({type(e).__name__}) - submitted anyway"
        )


def wayback_evidence(url):
    """Wayback snapshot = crawl evidence (NOT proof of Google indexing)."""
    try:
        r = requests.get("https://archive.org/wayback/available",
                         params={"url": url}, timeout=SIGNAL_TIMEOUT)
        data = r.json()
        snap = (data.get("archived_snapshots") or {}).get("closest") or {}
        if snap.get("available"):
            return snap.get("timestamp", ""), True
        return "", False
    except Exception:
        return "", False


# ---------------------------------------------------------------- signals

def ping_xml(url):
    host = urlparse(url).hostname or ""
    return (
        '<?xml version="1.0"?><methodCall>'
        "<methodName>weblogUpdates.ping</methodName><params>"
        f"<param><value><string>{host}</string></value></param>"
        f"<param><value><string>{url}</string></value></param>"
        "</params></methodCall>"
    )


def sig_websub(url):
    try:
        r = requests.post(
            "https://pubsubhubbub.appspot.com/",
            data={"hub.mode": "publish", "hub.url": url},
            timeout=SIGNAL_TIMEOUT)
        return ("sent", f"HTTP {r.status_code}") if r.status_code < 300 \
            else ("failed", f"HTTP {r.status_code}")
    except requests.RequestException as e:
        return "failed", type(e).__name__


def sig_twingly(url):
    try:
        r = requests.post(
            "https://ping.twingly.com/ping",
            data=ping_xml(url),
            headers={"Content-Type": "text/xml"},
            timeout=SIGNAL_TIMEOUT)
        return ("sent", f"HTTP {r.status_code}") if r.status_code < 300 \
            else ("failed", f"HTTP {r.status_code}")
    except requests.RequestException as e:
        return "failed", type(e).__name__


def sig_pingomatic(url):
    try:
        r = requests.post(
            "https://rpc.pingomatic.com/",
            data=ping_xml(url),
            headers={"Content-Type": "text/xml"},
            timeout=SIGNAL_TIMEOUT)
        return ("sent", f"HTTP {r.status_code}") if r.status_code < 300 \
            else ("failed", f"HTTP {r.status_code}")
    except requests.RequestException as e:
        return "failed", type(e).__name__


def sig_archive(url):
    try:
        r = requests.get("https://web.archive.org/save/" + url,
                         headers={"User-Agent": UA},
                         timeout=ARCHIVE_TIMEOUT, allow_redirects=True)
        if r.status_code < 300:
            return "sent", f"HTTP {r.status_code} (snapshot requested)"
        return "failed", f"HTTP {r.status_code}"
    except requests.RequestException as e:
        return "failed", type(e).__name__


def sig_mass_ping(url):
    host = urlparse(url).hostname or ""
    enc_url = quote(url, safe="")
    enc_host = quote(host, safe="")

    def hit(name, template):
        target = template.format(url=enc_url, host=enc_host)
        try:
            r = requests.get(target, headers={"User-Agent": UA},
                             timeout=MASS_PING_TIMEOUT)
            ok = r.status_code < 400
            return name, ("sent" if ok else "failed",
                          f"HTTP {r.status_code}")
        except requests.RequestException as e:
            return name, ("failed", type(e).__name__)

    results = {}
    with ThreadPoolExecutor(max_workers=9) as pool:
        futs = [pool.submit(hit, n, t) for n, t in MASS_PING]
        for fut in as_completed(futs):
            name, (state, detail) = fut.result()
            results[name] = {"state": state, "detail": detail}
    sent = sum(1 for v in results.values() if v["state"] == "sent")
    return results, sent


def sig_indexnow(url):
    key = os.environ.get("INDEXNOW_KEY", "").strip()
    if not key:
        return "skipped", "no IndexNow key in Secrets"
    host = urlparse(url).hostname or ""
    payload = {"host": host, "key": key,
               "keyLocation": f"https://{host}/{key}.txt",
               "urlList": [url]}
    notes = []
    for ep in INDEXNOW_ENDPOINTS:
        try:
            r = requests.post(ep, json=payload, timeout=SIGNAL_TIMEOUT)
            notes.append(f"{ep.split('/')[2]}: HTTP {r.status_code}")
            if r.status_code not in (200, 202):
                return "failed", "; ".join(notes)
        except requests.RequestException as e:
            return "failed", f"{ep}: {type(e).__name__}"
    return "sent", "; ".join(notes)


def sig_bing(url):
    api_key = os.environ.get("BING_API_KEY", "").strip()
    if not api_key:
        return "skipped", "no Bing API key in Secrets"
    host = urlparse(url).hostname or ""
    try:
        r = requests.post(
            "https://ssl.bing.com/webmaster/api.svc/json/SubmitUrlBatch"
            f"?apikey={api_key}",
            json={"siteUrl": f"https://{host}/", "urlList": [url]},
            timeout=SIGNAL_TIMEOUT)
        if r.status_code == 200:
            return "sent", f"HTTP 200 ({(r.json() or {}).get('d')})"
        return "failed", f"HTTP {r.status_code}: {r.text[:120]}"
    except requests.RequestException as e:
        return "failed", type(e).__name__


def sig_google_api(url):
    raw = os.environ.get("GOOGLE_SERVICE_ACCOUNT_JSON", "").strip()
    if not raw:
        return "skipped", "no service-account key in Secrets"
    try:
        from google.auth.transport.requests import Request
        from google.oauth2 import service_account
        info = json.loads(raw)
        creds = service_account.Credentials.from_service_account_info(
            info, scopes=["https://www.googleapis.com/auth/indexing"])
        creds.refresh(Request())
        r = requests.post(
            "https://indexing.googleapis.com/v3/urlNotifications:publish",
            json={"url": url, "type": "URL_UPDATED"},
            headers={"Authorization": f"Bearer {creds.token}"},
            timeout=SIGNAL_TIMEOUT)
        if r.status_code == 200:
            return "sent", "HTTP 200 (accepted for crawling, not a guarantee)"
        return "failed", f"HTTP {r.status_code}: {r.text[:200]}"
    except Exception as e:
        return "failed", f"{type(e).__name__}: {str(e)[:200]}"


def process_url(url, state):
    host = urlparse(url).hostname or ""
    prev = state.get(url, {})
    last = prev.get("last_submitted_at", "")
    if last:
        try:
            last_dt = datetime.strptime(last, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc)
            age_h = (datetime.now(timezone.utc) - last_dt).total_seconds() / 3600
            if age_h < DEDUPE_HOURS:
                log(f"SKIP {url} (submitted {age_h:.1f}h ago, dedupe 24h)")
                return None
        except ValueError:
            pass

    log(f"--- {url}")
    ok, reason = page_check(url)
    log(f"  filter: {'PASS' if ok else 'REJECT'} - {reason}")
    if not ok:
        rec = {"url": url, "host": host, "last_submitted_at": now_iso(),
               "status": "rejected", "filter": reason, "signals": {}}
        state[url] = rec
        return rec

    ts, has_snap = wayback_evidence(url)
    log(f"  wayback evidence: {'snapshot ' + ts if has_snap else 'none yet'}")

    signals = {}
    with ThreadPoolExecutor(max_workers=6) as pool:
        jobs = {
            pool.submit(sig_websub, url): "websub",
            pool.submit(sig_twingly, url): "twingly",
            pool.submit(sig_pingomatic, url): "pingomatic",
            pool.submit(sig_archive, url): "archive.org",
            pool.submit(sig_indexnow, url): "indexnow",
            pool.submit(sig_bing, url): "bing_submit",
            pool.submit(sig_google_api, url): "google_indexing_api",
        }
        for fut in as_completed(jobs):
            name = jobs[fut]
            try:
                sig_state, detail = fut.result()
            except Exception as e:  # never let one signal kill the run
                sig_state, detail = "failed", type(e).__name__
            signals[name] = {"state": sig_state, "detail": detail}
            log(f"  {name}: {sig_state} ({detail})")

    mass, mass_sent = sig_mass_ping(url)
    signals["mass_ping"] = {"state": "sent" if mass_sent else "failed",
                            "detail": f"{mass_sent}/{len(MASS_PING)} endpoints",
                            "endpoints": mass}
    log(f"  mass_ping: {mass_sent}/{len(MASS_PING)} endpoints")

    rec = {"url": url, "host": host, "last_submitted_at": now_iso(),
           "status": "submitted", "filter": reason,
           "wayback_snapshot": ts if has_snap else "",
           "signals": signals}
    state[url] = rec
    return rec


# ---------------------------------------------------------------- main

def write_csv(records):
    fields = ["url", "host", "last_submitted_at", "status", "filter",
              "wayback_snapshot", "websub", "twingly", "pingomatic",
              "archive.org", "mass_ping", "indexnow", "bing_submit",
              "google_indexing_api"]
    with open(CSV_FILE, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        for rec in records:
            sig = rec.get("signals", {})
            row = {"url": rec.get("url", ""), "host": rec.get("host", ""),
                   "last_submitted_at": rec.get("last_submitted_at", ""),
                   "status": rec.get("status", ""),
                   "filter": rec.get("filter", ""),
                   "wayback_snapshot": rec.get("wayback_snapshot", "")}
            for name in ("websub", "twingly", "pingomatic", "archive.org",
                         "indexnow", "bing_submit", "google_indexing_api"):
                s = sig.get(name, {})
                row[name] = f"{s.get('state', '')} ({s.get('detail', '')})"
            mp = sig.get("mass_ping", {})
            row["mass_ping"] = f"{mp.get('state', '')} ({mp.get('detail', '')})"
            w.writerow(row)


def main():
    urls = load_urls()
    log(f"Python indexer starting - {len(urls)} URLs")
    if not urls:
        log("No URLs in urls.txt and no EXTRA_URLS. Nothing to do.")
        return 0
    state = load_state()
    records = []
    for url in urls:
        try:
            rec = process_url(url, state)
            if rec:
                records.append(rec)
        except Exception as e:
            log(f"ERROR on {url}: {type(e).__name__}: {e}")
    save_state(state)
    all_records = [state[u] for u in urls if u in state]
    write_csv(all_records)
    submitted = sum(1 for r in records if r and r["status"] == "submitted")
    rejected = sum(1 for r in records if r and r["status"] == "rejected")
    skipped = len(urls) - len(records)
    log(f"DONE - submitted: {submitted}, rejected: {rejected}, "
        f"skipped (dedupe): {skipped}. Results in python/results.json + .csv")
    return 0


if __name__ == "__main__":
    sys.exit(main())
