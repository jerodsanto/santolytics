# Santolytics

A self-hosted analytics system for static sites. Parses Apache access logs, filters out bots, and generates a single-file HTML report with interactive charts.

## How It Works

```
Access Logs → analyze.js → report.json → report.html
```

1. **`run`** - Shell script that orchestrates everything (this is a personal example — edit it to match your server setup):
   - Downloads the latest GeoIP database (monthly updates from db-ip.com)
   - Fetches access logs from the server via scp
   - Estimates RSS subscriber count from feed request user agents (requires an XML feed; omit or adapt if you don't have one)
   - Runs the analyzer and generates the HTML report
   - Uploads the report back to the server

2. **`analyze.js`** - Node.js log parser that:
   - Parses Apache combined log format
   - Filters out bots, crawlers, and suspicious traffic
   - Aggregates stats by day and hour
   - Looks up visitor countries via GeoIP
   - Outputs JSON with all metrics

3. **`report.template.html`** - Single-file dashboard with:
   - Interactive charts (Chart.js)
   - Time filtering (Today, This Week, This Month, All Time, custom range)
   - Hourly breakdown for single-day views (in browser's local timezone)
   - Top pages, referrers, browsers, operating systems, countries
   - 404 tracking

## Installation

```bash
git clone https://github.com/jerodsanto/santolytics.git
cd santolytics
npm install
cp config.json.example config.json
```

Edit `config.json` to configure your site's domains and any IP blocklists (see [Configuration](#configuration)).

## Configuration

Copy `config.json.example` to `config.json` and customize:

```json
{
  "own_domains": ["example.com", "www.example.com"],
  "blocked_ips": [],
  "suspicious_ip_patterns": []
}
```

| Field | Description |
|---|---|
| `own_domains` | Your site's domains — referrals from these are excluded as self-referrals |
| `blocked_ips` | Specific IPs to block outright (e.g. known bot farm IPs) |
| `suspicious_ip_patterns` | Regex patterns matched against IPs to block entire ranges |

`config.json` is gitignored so your personal settings stay local.

## Usage

```bash
# Full run: fetch logs, analyze, upload report
./run

# Local only: regenerate from existing logs (no network)
./run --local
# or
./run -l
```

## Bot Filtering

The analyzer aggressively filters non-human traffic:

### User Agent Detection
- Known crawlers via [crawler-user-agents](https://github.com/monperrus/crawler-user-agents) package
- AI bots (GPTBot, ClaudeBot, PerplexityBot, etc.)
- SEO tools (Ahrefs, SEMrush, Screaming Frog, etc.)
- Social preview bots (Twitter, Facebook, Slack, Discord, etc.)
- Feed fetchers (Feedly, Feedbin, NewsBlur, etc.)
- HTTP libraries (curl, wget, Python requests, Go, etc.)
- Monitoring services (UptimeRobot, Pingdom, etc.)
- Truncated user agents (e.g., `AppleWebKit/537.36` without Chrome/Safari version)

### Request Filtering
- POST requests (static sites don't have POST endpoints)
- Static assets (CSS, JS, images, fonts)
- Feed requests (RSS/Atom XML)
- Utility paths (robots.txt, favicon.ico, .well-known)

### IP Filtering
- Known bot farm IP ranges (Alibaba Cloud HK: 8.212.x.x, 47.57.x.x)

## Report Features

### Time Filters
- **Today**: Shows last 24 hours with hourly granularity
- **This Week/Month**: Daily bars
- **All Time**: Full date range
- **Custom**: Date picker for any range
- Filter state persists in localStorage

### Panels
- **Stats Cards**: Visitor sessions, page views, bandwidth, RSS subscribers
- **Visitors Over Time**: Bar chart (hourly or daily depending on range)
- **Top Pages**: Most viewed pages with relative bars
- **Top Referrers**: Traffic sources
- **Referrer Landing Pages**: Which pages each referrer sends traffic to
- **Geographic Distribution**: Doughnut chart + country table with flags
- **Browsers/OS**: Doughnut charts with percentage tooltips
- **404 Not Found**: Missing pages being requested

## Dependencies

```bash
npm install ua-parser-js maxmind crawler-user-agents glob
```

- **ua-parser-js**: Browser/OS detection from user agents
- **maxmind**: GeoIP database reader
- **crawler-user-agents**: Community-maintained bot patterns
- **glob**: File pattern matching

## GeoIP Database

Uses the free [DB-IP Lite](https://db-ip.com/db/lite.php) database. The `run` script automatically downloads the current month's database if not present. Files are named `dbip-city-lite-YYYY-MM.mmdb`.

## Output

- **report.json**: Raw analytics data (can be used for other purposes)
- **report.html**: Self-contained dashboard (no external dependencies except Chart.js CDN)
