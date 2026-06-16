#!/usr/bin/env node
/**
 * stats analyzer - generates time-series analytics from access logs
 *
 * Usage: ./analyze.js logs/access.log* > report.json
 */

import { createReadStream, existsSync } from "fs";
import { stat, readFile, writeFile, mkdir } from "fs/promises";
import path from "path";
import { createInterface } from "readline";
import { UAParser } from "ua-parser-js";
import maxmind from "maxmind";
import { createRequire } from "module";

// Load crawler-user-agents JSON (workaround for ESM JSON import)
const require = createRequire(import.meta.url);
const crawlerAgents = require("crawler-user-agents");

// Load site-specific config (copy config.json.example to config.json and customize)
let config = {};
try {
  config = require("./config.json");
} catch {
  process.stderr.write(
    "Warning: config.json not found. Copy config.json.example to config.json and customize.\n",
  );
}

// Apache COMBINED log format regex
const LOG_PATTERN =
  /^(\S+) \S+ \S+ \[([^\]]+)\] "(\S+) (\S+) [^"]*" (\d+) (\d+|-) "([^"]*)" "([^"]*)"/;

const BLOCKED_IPS = new Set(config.blocked_ips ?? []);
const SUSPICIOUS_IP_PATTERNS = (config.suspicious_ip_patterns ?? []).map(
  (p) => new RegExp(p),
);
const OWN_DOMAINS = new Set(config.own_domains ?? []);

const STATIC_EXTENSIONS = new Set([
  ".css",
  ".js",
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".ico",
  ".woff",
  ".woff2",
  ".svg",
  ".webp",
  ".avif",
]);

// Group multiple referrer hosts under a single display name.
// Hosts should be lowercase and without "www." prefix.
const REFERRER_GROUPS = {
  Baidu: ["baidu.net", "m.baidu.com"],
  Bing: ["bing.com", "bing.net"],
  Bluesky: ["bsky.app", "go.bsky.app"],
  Changelog: ["changelog.com", "email.changelog.com"],
  DuckDuckGo: ["duckduckgo.com"],
  GitHub: ["github.com"],
  Gmail: ["mail.google.com", "com.google.android.gm"],
  Google: ["google.com", "google.co.uk", "google.net"],
  "Hacker News": [
    "news.ycombinator.com",
    "hnagg.com",
    "hacker-news.firebaseio.com",
  ],
  Kagi: ["kagi.com"],
  LinkedIn: ["linkedin.com", "com.linkedin.android"],
  Lobsters: ["lobste.rs"],
  Mastodon: [
    "mas.to",
    "phanpy.social",
    "org.joinmastodon.android",
    "mastodon.social",
  ],
  Reddit: ["reddit.com", "old.reddit.com"],
  X: ["t.co"],
};
const REFERRER_GROUP_LOOKUP = new Map(
  Object.entries(REFERRER_GROUPS).flatMap(([name, hosts]) =>
    hosts.map((h) => [h, name]),
  ),
);

// Normalize URL paths for consistent counting
function normalizePath(path) {
  if (!path || path === "/") return "/";

  // Remove query strings and fragments
  let normalized = path.split("?")[0].split("#")[0];

  // Remove trailing slash (except for root)
  if (normalized.length > 1 && normalized.endsWith("/")) {
    normalized = normalized.slice(0, -1);
  }

  // Lowercase for consistency
  normalized = normalized.toLowerCase();

  return normalized;
}

// Normalize referrer hostnames
function normalizeReferrerHost(host) {
  if (!host) return null;

  // Lowercase
  let normalized = host.toLowerCase();

  // Remove www. prefix for consistency
  if (normalized.startsWith("www.")) {
    normalized = normalized.slice(4);
  }

  const group = REFERRER_GROUP_LOOKUP.get(normalized);
  if (group) return group;

  return normalized;
}

// Build crawler regex from crawler-user-agents package
const crawlerPatterns = crawlerAgents.map((c) => new RegExp(c.pattern, "i"));

// Additional bot patterns not in crawler-user-agents
const additionalBotPatterns = [
  // AI bots
  /chatgpt/i,
  /gptbot/i,
  /claudebot/i,
  /anthropic/i,
  /oai-searchbot/i,
  /perplexitybot/i,
  /cohere-ai/i,

  // SEO/marketing bots
  /ahrefsbot/i,
  /semrushbot/i,
  /mj12bot/i,
  /dotbot/i,
  /rogerbot/i,
  /screaming frog/i,
  /seranking/i,
  /serpstat/i,
  /dataforseo/i,
  /awariobot/i,
  /barkrowler/i,

  // Social media preview bots
  /twitterbot/i,
  /facebookexternalhit/i,
  /facebot/i,
  /linkedinbot/i,
  /slackbot/i,
  /slack-imgproxy/i,
  /telegrambot/i,
  /whatsapp/i,
  /discordbot/i,
  /skypeuripreview/i,

  // Search engine bots
  /googlebot/i,
  /bingbot/i,
  /yandexbot/i,
  /baiduspider/i,
  /duckduckbot/i,
  /sogou/i,
  /exabot/i,
  /petalbot/i,
  /bytespider/i,
  /applebot/i,
  /amazonbot/i,
  /tiktokspider/i,

  // Feed fetchers and aggregators
  /feedfetcher/i,
  /feedly/i,
  /feedbin/i,
  /newsblur/i,
  /inoreader/i,
  /blogtrottr/i,
  /feedspot/i,
  /theoldreader/i,
  /netvibes/i,
  /universalfeedparser/i,
  /feedvalidator/i,
  /feedburner/i,

  // Generic programmatic clients (not real browsers)
  /^ruby$/i,
  /^python/i,
  /^java\//i,
  /^go-http-client/i,
  /^curl\//i,
  /^wget\//i,
  /^libwww-perl/i,
  /^lwp-/i,
  /^php\//i,
  /^perl/i,
  /aiohttp/i,
  /httpx/i,
  /axios/i,
  /node-fetch/i,
  /undici/i,
  /got\//i,
  /request\//i,
  /urllib/i,
  /requests\//i,
  /mechanize/i,
  /scrapy/i,
  /httpclient/i,
  /okhttp/i,
  /apache-httpclient/i,
  /ahc\//i,

  // Headless browsers and automation
  /headless/i,
  /phantomjs/i,
  /selenium/i,
  /puppeteer/i,
  /playwright/i,
  /webdriver/i,
  /cypress/i,

  // Monitoring and uptime checkers
  /uptimerobot/i,
  /pingdom/i,
  /statuscake/i,
  /site24x7/i,
  /newrelic/i,
  /datadog/i,
  /gtmetrix/i,
  /pagespeed/i,
  /lighthouse/i,

  // Archive and research bots
  /archive\.org/i,
  /wayback/i,
  /ccbot/i,
  /ia_archiver/i,

  // Generic bot identifiers
  /\(compatible;\s*bot\)/i,
  /\+https?:\/\/.*bot/i,

  // Misc bots
  /drupalbot/i,
  /wordpressbot/i,
  /hubspot/i,
  /mailchimp/i,
  /preview/i,
  /validator/i,
  /checker/i,
  /spider/i,
  /crawl/i,
  /scraper/i,
  /fetch/i,
  /scanner/i,
  /probe/i,
  /monitor/i,
  /kagi-fetcher/i,
  /iboub[o0]t/i,
  /quiethumansbot/i,

  // iOS/macOS background networking (not real page views)
  /^networkingextension\//i,
  /^com\.apple\.webkit\.networking/i,

  // Empty or suspicious
  /^-$/,
  /^\s*$/,
];

function isCrawler(ua) {
  if (!ua || ua === "-" || ua.trim() === "") return true;

  // Check crawler-user-agents package patterns
  if (crawlerPatterns.some((pattern) => pattern.test(ua))) return true;

  // Check our additional patterns
  if (additionalBotPatterns.some((pattern) => pattern.test(ua))) return true;

  // Suspiciously short or truncated user agents (real browsers have longer UAs)
  if (ua.length < 20) return true;

  // Truncated AppleWebKit UA without KHTML/Chrome/Safari - common bot fingerprint
  // Real browsers: "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/..."
  // Bots often use: "AppleWebKit/537.36" and stop there
  if (/AppleWebKit\/[\d.]+\s*$/.test(ua)) return true;

  // User agents that don't look like browsers (no Mozilla, no browser engine)
  const looksLikeBrowser =
    /mozilla|webkit|gecko|chrome|safari|firefox|edge|opera|trident/i.test(ua);
  const hasVersion = /\/[\d.]+/.test(ua);
  if (!looksLikeBrowser && !hasVersion) return true;

  return false;
}

function isStatic(path) {
  const lastDot = path.lastIndexOf(".");
  if (lastDot === -1) return false;
  const ext = path.slice(lastDot).toLowerCase();
  return STATIC_EXTENSIONS.has(ext);
}

function isFeed(path) {
  return path.endsWith(".xml");
}

// Directories to exclude from stats (not real page views)
const EXCLUDED_DIRS = ["/sounds"];

// Utility paths that aren't real page views
const UTILITY_PATHS = new Set([
  "/robots.txt",
  "/favicon.ico",
  "/sitemap.xml",
  "/.well-known",
]);

function isUtilityPath(path) {
  if (UTILITY_PATHS.has(path)) return true;
  if (path.startsWith("/.well-known")) return true;
  return false;
}

function getExternalReferrer(referrer) {
  if (!referrer || referrer === "-") return null;
  try {
    const url = new URL(referrer);
    const host = url.hostname.toLowerCase();
    if (!host) return null;

    // Filter out own domains (self-referrals)
    if (OWN_DOMAINS.has(host)) return null;

    // Also check without www
    const hostNoWww = host.startsWith("www.") ? host.slice(4) : host;
    if (OWN_DOMAINS.has(hostNoWww)) return null;

    // Return normalized host (without www for consistency)
    return normalizeReferrerHost(host);
  } catch {
    return null;
  }
}

function parseLogLine(line) {
  const match = line.match(LOG_PATTERN);
  if (!match) return null;

  const [, ip, timeStr, method, path, status, bytes, referrer, ua] = match;

  // Parse timestamp: 02/Feb/2026:01:49:51 -0800
  const timeParts = timeStr.match(
    /(\d+)\/(\w+)\/(\d+):(\d+):(\d+):(\d+) ([+-]\d+)/,
  );
  if (!timeParts) return null;

  const [, day, monthStr, year, hour, min, sec, tz] = timeParts;
  const months = {
    Jan: 0,
    Feb: 1,
    Mar: 2,
    Apr: 3,
    May: 4,
    Jun: 5,
    Jul: 6,
    Aug: 7,
    Sep: 8,
    Oct: 9,
    Nov: 10,
    Dec: 11,
  };
  const month = months[monthStr];

  const date = new Date(
    Date.UTC(
      parseInt(year),
      month,
      parseInt(day),
      parseInt(hour) - parseInt(tz) / 100,
      parseInt(min),
      parseInt(sec),
    ),
  );

  return {
    ip,
    date,
    method,
    path: normalizePath(path),
    status: parseInt(status),
    bytes: bytes === "-" ? 0 : parseInt(bytes),
    referrer,
    ua,
  };
}

function createDayData() {
  return {
    visitors: new Set(),
    hits: 0,
    bytes: 0,
    pages: new Map(),
    referrers: new Map(),
    referrerPages: new Map(),
    browsers: new Map(),
    os: new Map(),
    devices: new Map(),
    countries: new Map(),
    notFound: new Map(),
    notFoundReferrers: new Map(),
    ipHits: new Map(),
    hours: Array.from({ length: 24 }, () => ({ visitors: new Set(), hits: 0 })),
  };
}

function incrementMap(map, key, amount = 1) {
  map.set(key, (map.get(key) || 0) + amount);
}

class StatsAnalyzer {
  constructor(geoipDb) {
    this.geoip = geoipDb;
    this.days = new Map();
    this.linesProcessed = 0;
    this.linesSkipped = 0;
  }

  getDay(dateKey) {
    if (!this.days.has(dateKey)) {
      this.days.set(dateKey, createDayData());
    }
    return this.days.get(dateKey);
  }

  getCountry(ip) {
    try {
      const result = this.geoip.get(ip);
      if (result?.country?.iso_code) {
        return result.country.iso_code;
      }
    } catch {}
    return "Unknown";
  }

  processLine(line) {
    const entry = parseLogLine(line);
    if (!entry) {
      this.linesSkipped++;
      return;
    }

    // Skip known bot IPs and suspicious ranges
    if (
      BLOCKED_IPS.has(entry.ip) ||
      SUSPICIOUS_IP_PATTERNS.some((p) => p.test(entry.ip))
    ) {
      this.linesSkipped++;
      return;
    }

    // Skip crawlers, static files, feeds, utility paths, POST requests
    if (isCrawler(entry.ua)) {
      this.linesSkipped++;
      return;
    }
    if (isStatic(entry.path)) {
      this.linesSkipped++;
      return;
    }
    if (isFeed(entry.path)) {
      this.linesSkipped++;
      return;
    }
    if (isUtilityPath(entry.path)) {
      this.linesSkipped++;
      return;
    }
    if (EXCLUDED_DIRS.some((dir) => entry.path.startsWith(dir))) {
      this.linesSkipped++;
      return;
    }
    // POST requests to a static blog are always bots/probes
    if (entry.method === "POST") {
      this.linesSkipped++;
      return;
    }

    const dateKey = entry.date.toISOString().slice(0, 10);
    const day = this.getDay(dateKey);

    // Per-IP rate limit — no real visitor views 50+ pages/day
    const ipCount = (day.ipHits.get(entry.ip) || 0) + 1;
    day.ipHits.set(entry.ip, ipCount);
    if (ipCount > 50) {
      this.linesSkipped++;
      return;
    }

    this.linesProcessed++;

    // Core metrics
    day.visitors.add(entry.ip);
    day.hits++;
    day.bytes += entry.bytes;

    // Hourly metrics
    const hour = entry.date.getUTCHours();
    day.hours[hour].visitors.add(entry.ip);
    day.hours[hour].hits++;

    // Pages (only successful requests)
    if (entry.status >= 200 && entry.status < 400) {
      incrementMap(day.pages, entry.path);
    }

    // Referrers
    const refHost = getExternalReferrer(entry.referrer);
    if (refHost) {
      incrementMap(day.referrers, refHost);

      // Track which pages each referrer sends traffic to
      if (!day.referrerPages.has(refHost)) {
        day.referrerPages.set(refHost, new Map());
      }
      incrementMap(day.referrerPages.get(refHost), entry.path);
    }

    // Browser, OS & device from user agent
    const parser = new UAParser(entry.ua);
    const browser = parser.getBrowser().name || "Unknown";
    const os = parser.getOS().name || "Unknown";
    const deviceType = parser.getDevice().type || "desktop";
    incrementMap(day.browsers, browser);
    incrementMap(day.os, os);
    incrementMap(day.devices, deviceType);

    // Geography
    const country = this.getCountry(entry.ip);
    incrementMap(day.countries, country);

    // 404s
    if (entry.status === 404) {
      incrementMap(day.notFound, entry.path);

      // Track referrers for 404s
      const ref404 = getExternalReferrer(entry.referrer);
      if (ref404) {
        if (!day.notFoundReferrers.has(entry.path)) {
          day.notFoundReferrers.set(entry.path, new Map());
        }
        incrementMap(day.notFoundReferrers.get(entry.path), ref404);
      }
    }
  }

  async processFile(filePath) {
    const stream = createReadStream(filePath, { encoding: "utf8" });
    const rl = createInterface({ input: stream, crlfDelay: Infinity });

    for await (const line of rl) {
      this.processLine(line);
    }
  }

  // Merge another analyzer's day data into this one (used when restoring from cache).
  // Note: per-IP rate limit is applied during parse, so it does not span files merged
  // post-hoc. This is acceptable since each rotated log covers ~24h.
  mergeDays(otherDays) {
    for (const [dateKey, otherDay] of otherDays) {
      const day = this.getDay(dateKey);

      for (const ip of otherDay.visitors) day.visitors.add(ip);
      day.hits += otherDay.hits;
      day.bytes += otherDay.bytes;

      mergeMap(day.pages, otherDay.pages);
      mergeMap(day.referrers, otherDay.referrers);
      mergeMap(day.browsers, otherDay.browsers);
      mergeMap(day.os, otherDay.os);
      mergeMap(day.devices, otherDay.devices);
      mergeMap(day.countries, otherDay.countries);
      mergeMap(day.notFound, otherDay.notFound);
      mergeMap(day.ipHits, otherDay.ipHits);

      mergeMapOfMaps(day.referrerPages, otherDay.referrerPages);
      mergeMapOfMaps(day.notFoundReferrers, otherDay.notFoundReferrers);

      for (let h = 0; h < 24; h++) {
        for (const ip of otherDay.hours[h].visitors) {
          day.hours[h].visitors.add(ip);
        }
        day.hours[h].hits += otherDay.hours[h].hits;
      }
    }
  }

  toJSON() {
    const sortedDates = [...this.days.keys()].sort();

    const days = {};
    for (const dateKey of sortedDates) {
      const day = this.days.get(dateKey);

      // Convert Maps to sorted arrays of [key, value] for top-N display
      // and objects for smaller datasets
      days[dateKey] = {
        visitors: day.visitors.size,
        hits: day.hits,
        bytes: day.bytes,
        pages: mapToSortedObject(day.pages),
        referrers: mapToSortedObject(day.referrers),
        referrerPages: mapOfMapsToObject(day.referrerPages),
        browsers: mapToSortedObject(day.browsers),
        os: mapToSortedObject(day.os),
        devices: mapToSortedObject(day.devices),
        countries: mapToSortedObject(day.countries),
        notFound: mapToSortedObject(day.notFound),
        notFoundReferrers: mapOfMapsToObject(day.notFoundReferrers),
        hours: day.hours.map((h) => ({
          visitors: h.visitors.size,
          hits: h.hits,
        })),
      };
    }

    return {
      generated: new Date().toISOString(),
      meta: {
        linesProcessed: this.linesProcessed,
        linesSkipped: this.linesSkipped,
        daysCount: sortedDates.length,
        dateRange:
          sortedDates.length > 0
            ? {
                start: sortedDates[0],
                end: sortedDates[sortedDates.length - 1],
              }
            : null,
      },
      days,
    };
  }
}

// Convert Map to object, sorted by value descending
function mapToSortedObject(map) {
  const entries = [...map.entries()].sort((a, b) => b[1] - a[1]);
  return Object.fromEntries(entries);
}

// Convert Map of Maps to nested object
function mapOfMapsToObject(mapOfMaps) {
  const result = {};
  for (const [key, innerMap] of mapOfMaps) {
    result[key] = mapToSortedObject(innerMap);
  }
  return result;
}

function mergeMap(target, source) {
  for (const [k, v] of source) {
    target.set(k, (target.get(k) || 0) + v);
  }
}

function mergeMapOfMaps(target, source) {
  for (const [k, innerMap] of source) {
    if (!target.has(k)) target.set(k, new Map());
    mergeMap(target.get(k), innerMap);
  }
}

// Per-file cache: dated rotated logs (access.log.YYYY-MM-DD) are immutable, so
// we parse each one once and reuse the result on subsequent runs.
const CACHE_DIR = "cache";
const CACHE_VERSION = 1;

function isCacheable(logPath) {
  return /^access\.log\.\d{4}-\d{2}-\d{2}$/.test(path.basename(logPath));
}

function cachePathFor(logPath) {
  return path.join(CACHE_DIR, path.basename(logPath) + ".json");
}

function serializeMapOfMaps(m) {
  return Object.fromEntries(
    [...m].map(([k, inner]) => [k, Object.fromEntries(inner)]),
  );
}

function deserializeMapOfMaps(obj) {
  return new Map(
    Object.entries(obj).map(([k, inner]) => [
      k,
      new Map(Object.entries(inner)),
    ]),
  );
}

function serializeDay(day) {
  return {
    visitors: [...day.visitors],
    hits: day.hits,
    bytes: day.bytes,
    pages: Object.fromEntries(day.pages),
    referrers: Object.fromEntries(day.referrers),
    referrerPages: serializeMapOfMaps(day.referrerPages),
    browsers: Object.fromEntries(day.browsers),
    os: Object.fromEntries(day.os),
    devices: Object.fromEntries(day.devices),
    countries: Object.fromEntries(day.countries),
    notFound: Object.fromEntries(day.notFound),
    notFoundReferrers: serializeMapOfMaps(day.notFoundReferrers),
    ipHits: Object.fromEntries(day.ipHits),
    hours: day.hours.map((h) => ({ visitors: [...h.visitors], hits: h.hits })),
  };
}

function deserializeDay(obj) {
  return {
    visitors: new Set(obj.visitors),
    hits: obj.hits,
    bytes: obj.bytes,
    pages: new Map(Object.entries(obj.pages)),
    referrers: new Map(Object.entries(obj.referrers)),
    referrerPages: deserializeMapOfMaps(obj.referrerPages),
    browsers: new Map(Object.entries(obj.browsers)),
    os: new Map(Object.entries(obj.os)),
    devices: new Map(Object.entries(obj.devices)),
    countries: new Map(Object.entries(obj.countries)),
    notFound: new Map(Object.entries(obj.notFound)),
    notFoundReferrers: deserializeMapOfMaps(obj.notFoundReferrers),
    ipHits: new Map(Object.entries(obj.ipHits)),
    hours: obj.hours.map((h) => ({
      visitors: new Set(h.visitors),
      hits: h.hits,
    })),
  };
}

async function readCache(logPath) {
  const cacheFile = cachePathFor(logPath);
  if (!existsSync(cacheFile)) return null;
  let logStat;
  try {
    logStat = await stat(logPath);
  } catch {
    return null;
  }
  let cached;
  try {
    cached = JSON.parse(await readFile(cacheFile, "utf8"));
  } catch {
    return null;
  }
  if (
    cached.cacheVersion !== CACHE_VERSION ||
    cached.size !== logStat.size ||
    cached.mtime !== logStat.mtimeMs
  ) {
    return null;
  }
  return {
    days: new Map(
      Object.entries(cached.days).map(([k, v]) => [k, deserializeDay(v)]),
    ),
    linesProcessed: cached.linesProcessed,
    linesSkipped: cached.linesSkipped,
  };
}

async function writeCache(logPath, payload) {
  await mkdir(CACHE_DIR, { recursive: true });
  const logStat = await stat(logPath);
  const data = {
    cacheVersion: CACHE_VERSION,
    filename: path.basename(logPath),
    mtime: logStat.mtimeMs,
    size: logStat.size,
    linesProcessed: payload.linesProcessed,
    linesSkipped: payload.linesSkipped,
    days: Object.fromEntries(
      [...payload.days].map(([k, v]) => [k, serializeDay(v)]),
    ),
  };
  await writeFile(cachePathFor(logPath), JSON.stringify(data));
}

// Main
async function main() {
  const args = process.argv.slice(2);

  if (args.length === 0) {
    console.error("Usage: ./analyze.js <logfile> [logfile...]");
    console.error("Example: ./analyze.js logs/access.log*");
    process.exit(1);
  }

  // Find geoip database
  const geoipPath =
    args.find((a) => a.endsWith(".mmdb")) || (await findGeoipDb());

  const logFiles = args.filter((a) => !a.endsWith(".mmdb"));

  if (!geoipPath) {
    console.error(
      "Error: No GeoIP database found. Please provide path or place .mmdb file in current directory.",
    );
    process.exit(1);
  }

  console.error(`Loading GeoIP database: ${geoipPath}`);
  const geoipDb = await maxmind.open(geoipPath);

  const analyzer = new StatsAnalyzer(geoipDb);
  let cacheHits = 0;
  let cacheMisses = 0;

  for (const filePath of logFiles) {
    if (isCacheable(filePath)) {
      const cached = await readCache(filePath);
      if (cached) {
        analyzer.mergeDays(cached.days);
        analyzer.linesProcessed += cached.linesProcessed;
        analyzer.linesSkipped += cached.linesSkipped;
        cacheHits++;
        continue;
      }

      console.error(`Processing: ${filePath}`);
      cacheMisses++;
      const sub = new StatsAnalyzer(geoipDb);
      await sub.processFile(filePath);
      await writeCache(filePath, {
        days: sub.days,
        linesProcessed: sub.linesProcessed,
        linesSkipped: sub.linesSkipped,
      });
      analyzer.mergeDays(sub.days);
      analyzer.linesProcessed += sub.linesProcessed;
      analyzer.linesSkipped += sub.linesSkipped;
    } else {
      console.error(`Processing: ${filePath}`);
      await analyzer.processFile(filePath);
    }
  }

  console.error(
    `Done. Processed ${analyzer.linesProcessed.toLocaleString()} lines, skipped ${analyzer.linesSkipped.toLocaleString()} (cache: ${cacheHits} hit, ${cacheMisses} miss)`,
  );

  console.log(JSON.stringify(analyzer.toJSON(), null, 2));
}

async function findGeoipDb() {
  const { glob } = await import("glob");
  const files = await glob("*.mmdb");
  return files[0] || null;
}

main().catch((err) => {
  console.error("Error:", err);
  process.exit(1);
});
