const { fetchWithTimeout } = require('./upstream-http');

const ACCOUNT_TTL = 120_000;
const count = value => Number.isSafeInteger(value) && value >= 0;
function readNumber(headers, name) {
  const raw = headers?.get?.(name);
  return /^\d+$/.test(raw) && count(Number(raw)) ? Number(raw) : null;
}

// Only retain counters. Account endpoints also return identifying information.
function createQuotaMonitor({ ipinfoKey, shodanKey, timeoutMs = 2500 }) {
  const last = {};
  let nextCheck = 0;
  let pending;

  function record(provider, limit, remaining, resetAt = null) {
    if (!count(remaining) || (limit !== null && (!count(limit) || remaining > limit))) return false;
    last[provider] = { limit, remaining, resetAt, observedAt: Date.now() };
    return true;
  }

  function observe(provider, headers) {
    const suffix = provider === 'openai' ? '-requests' : '';
    const limit = readNumber(headers, 'x-ratelimit-limit' + suffix);
    const remaining = readNumber(headers, 'x-ratelimit-remaining' + suffix);
    const reset = readNumber(headers, 'x-ratelimit-reset' + suffix);
    if (limit === null) return;
    const resetAt = reset && reset < 1e11 ? reset * 1000 : null;
    record(provider, limit, remaining, resetAt);
  }

  async function check(key, url, headers, extract) {
    try {
      const response = await fetchWithTimeout(url, { headers, redirect: 'error' }, Math.min(timeoutMs, 2500));
      if (response.ok && record(key, ...extract(await response.json()))) return;
    } catch {
      // A quota outage must never delay or mark the threat feed as unavailable.
    }
    last[key] = { ...last[key], unavailable: true };
  }

  function refresh() {
    if (pending || Date.now() < nextCheck) return pending;
    nextCheck = Date.now() + ACCOUNT_TTL;
    const tasks = [];
    if (ipinfoKey) tasks.push(check('ipinfo', 'https://ipinfo.io/me',
      { Authorization: 'Bearer ' + ipinfoKey },
      data => [data.requests.limit, data.requests.remaining]));
    if (shodanKey) tasks.push(check('shodan',
      'https://api.shodan.io/api-info?key=' + encodeURIComponent(shodanKey), {},
      data => [data.usage_limits?.query_credits >= 0 ? data.usage_limits.query_credits : null, data.query_credits]));
    pending = Promise.all(tasks).finally(() => { pending = null; });
    return pending;
  }

  function snapshot(key) {
    const value = last[key];
    if (!value || (value.resetAt && value.resetAt <= Date.now())) return {};
    return { ...value };
  }

  return { observe, refresh, snapshot };
}

module.exports = { createQuotaMonitor };
