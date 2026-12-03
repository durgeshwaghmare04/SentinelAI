/**
 * SentinelAI+ — Threat intelligence enrichment.
 *
 * Default provider: ip-api.com's free JSON endpoint (no API key, ~45
 * requests/min). Results are cached in the threat_intelligence table so the
 * same IP is never looked up twice. Private/local IPs are recognised and
 * skipped (there is nothing to look up). On failure/timeout/rate-limit, the
 * function returns source:"unavailable" — it NEVER invents a reputation.
 *
 * NOTE: this build/sandbox environment's network egress is restricted and
 * cannot reach ip-api.com, so this code path could not be live-tested during
 * development. It is a standard fetch() call against a documented public
 * API and will work once run somewhere with normal internet access — verify
 * it once after setup (see docs/setup.md).
 */
const db = require('../db/database');

const PRIVATE_RANGES = [
  /^10\./, /^192\.168\./, /^172\.(1[6-9]|2\d|3[0-1])\./, /^127\./, /^169\.254\./,
];

function isPrivateIp(ip) {
  return PRIVATE_RANGES.some((re) => re.test(ip));
}

async function fetchFromProvider(ip) {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 4000);
  try {
    const res = await fetch(
      `http://ip-api.com/json/${ip}?fields=status,message,country,city,isp,as,query`,
      { signal: controller.signal }
    );
    clearTimeout(timeout);
    if (!res.ok) return { ok: false, reason: `HTTP ${res.status}` };
    const data = await res.json();
    if (data.status !== 'success') return { ok: false, reason: data.message || 'lookup failed' };
    return {
      ok: true,
      country: data.country || null,
      city: data.city || null,
      isp: data.isp || null,
      asn: data.as || null,
      raw: data,
    };
  } catch (err) {
    clearTimeout(timeout);
    return { ok: false, reason: err.name === 'AbortError' ? 'timeout' : err.message };
  }
}

/**
 * Returns a threat_intelligence row (from cache or a fresh lookup).
 * Reputation is intentionally basic (this free tier has no reputation
 * feed) — "unknown" rather than fabricated. Wire in AbuseIPDB/VirusTotal
 * via IPINFO_TOKEN/ABUSEIPDB_API_KEY in .env for a real reputation score.
 */
async function enrichIp(ip) {
  const cached = db.prepare('SELECT * FROM threat_intelligence WHERE ip = ?').get(ip);
  if (cached) return cached;

  if (isPrivateIp(ip)) {
    const row = {
      ip, country: 'Private/Internal', city: null, isp: null, asn: null,
      reputation: 'n/a', source: 'internal', raw_response: null,
    };
    db.prepare(`
      INSERT OR REPLACE INTO threat_intelligence (ip, country, city, isp, asn, reputation, source, raw_response)
      VALUES (@ip, @country, @city, @isp, @asn, @reputation, @source, @raw_response)
    `).run(row);
    return row;
  }

  const result = await fetchFromProvider(ip);
  const row = result.ok
    ? {
      ip, country: result.country, city: result.city, isp: result.isp, asn: result.asn,
      reputation: 'unknown', source: 'ip-api', raw_response: JSON.stringify(result.raw),
    }
    : {
      ip, country: null, city: null, isp: null, asn: null,
      reputation: 'unavailable', source: `unavailable (${result.reason})`, raw_response: null,
    };

  db.prepare(`
    INSERT OR REPLACE INTO threat_intelligence (ip, country, city, isp, asn, reputation, source, raw_response, last_updated)
    VALUES (@ip, @country, @city, @isp, @asn, @reputation, @source, @raw_response, datetime('now'))
  `).run(row);

  return row;
}

module.exports = { enrichIp, isPrivateIp };
