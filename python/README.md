# Python Indexer

Server-side indexer for the URL Indexing Tool. Runs on GitHub Actions,
free, no server of your own, no tab left open.

## How it runs

- **Schedule:** every 6 hours (`.github/workflows/indexer.yml`).
- **Manual run:** repo → Actions → Python Indexer → Run workflow.
  You can paste extra URLs in the run box (one per line).
- **Results:** `python/results.json` and `python/results.csv` are committed
  back to the repo after every run, with an honest per-destination status
  for each URL (sent / failed / skipped + reason). Nothing is faked.

## How to add URLs

Edit `python/urls.txt` in the repo (one URL per line). The next scheduled
run picks it up. A URL submitted in the last 24 hours is skipped
(dedupe), so re-adding a link does not spam the signals.

## Signals sent (server-side, no browser blocks)

WebSub, Twingly, Ping-o-matic, Archive.org Save Page Now, Mass Ping
(18 endpoints). Plus, only when the matching secret is set:

- **IndexNow** (`INDEXNOW_KEY`) — only works for domains hosting the
  key file. Random backlinks skip it.
- **Bing Submit** (`BING_API_KEY`) — Bing Webmaster API key.
- **Google Indexing API** (`GOOGLE_SERVICE_ACCOUNT_JSON`) — the
  service-account JSON. Google only accepts URLs on properties the
  service account owns in Search Console, otherwise it returns
  HTTP 403. That is logged honestly, never hidden.

## Secrets (optional)

Repo → Settings → Secrets and variables → Actions → New repository secret.
The values are never written into the repo or shown in logs.

## Honest limits

No tool can force Google to index a page. A signal marked "sent" means
the ping left the server. Indexing is Google's decision, usually
48 to 72 hours after the signals. The Wayback snapshot recorded in the
results is crawl evidence, not proof of Google indexing.
