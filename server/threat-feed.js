const { setTimeout: wait } = require('node:timers/promises');

class ThreatFeedError extends Error {
  constructor(code, status) {
    super(code);
    this.code = code;
    this.status = status;
  }
}

function createThreatFeed({ aggregate, now = Date.now, ttlMs = 60_000, staleMs = 300_000, timeoutMs = 15_000, maxEntries = 20, maxInFlight = 4, onRefreshError = () => {} }) {
  const cache = new Map();
  const inFlight = new Map();
  const metrics = { freshHits: 0, staleHits: 0, refreshes: 0, coalesced: 0, failures: 0, timeouts: 0, busy: 0 };
  let latestRefresh = null;

  function snapshot(entry, cached, stale = false) {
    const { timestamp, ...data } = entry;
    return { ...data, cached, stale, cacheAgeMs: Math.max(0, now() - timestamp) };
  }

  function refresh(key, mode, threshold) {
    metrics.refreshes += 1;
    const pending = Promise.resolve()
      .then(() => aggregate(mode, threshold))
      .then(({ attacks, degraded, degradedReason, sourcesUsed }) => {
        const entry = { attacks, degraded: Boolean(degraded), degradedReason: degradedReason || null, sourcesUsed: sourcesUsed || [], timestamp: now() };
        if (entry.degraded && attacks.length === 0) return entry;
        cache.delete(key);
        cache.set(key, entry);
        latestRefresh = entry.timestamp;
        if (cache.size > maxEntries) cache.delete(cache.keys().next().value);
        return entry;
      })
      .catch((error) => {
        metrics.failures += 1;
        onRefreshError(error);
        throw error;
      })
      .finally(() => inFlight.delete(key));
    inFlight.set(key, pending);
    return pending;
  }

  async function get(mode, threshold = 70) {
    const key = `${mode}|${threshold}`;
    const cached = cache.get(key);
    if (cached && now() - cached.timestamp < ttlMs) {
      metrics.freshHits += 1;
      return snapshot(cached, true);
    }

    const controller = new AbortController();
    try {
      let pending = inFlight.get(key);
      if (pending) {
        metrics.coalesced += 1;
      } else {
        if (inFlight.size >= maxInFlight) {
          metrics.busy += 1;
          throw new ThreatFeedError('aggregation_busy', 503);
        }
        pending = refresh(key, mode, threshold);
      }
      // A timed-out client leaves the shared refresh in place for other callers.
      const entry = await Promise.race([
        pending,
        wait(timeoutMs, null, { signal: controller.signal }).then(() => {
          metrics.timeouts += 1;
          throw new ThreatFeedError('aggregation_timeout', 504);
        }),
      ]);
      if (entry.degraded && entry.attacks.length === 0 && cached && now() - cached.timestamp < staleMs) {
        metrics.staleHits += 1;
        return snapshot(cached, true, true);
      }
      return snapshot(entry, false);
    } catch (error) {
      if (cached && now() - cached.timestamp < staleMs) {
        metrics.staleHits += 1;
        return snapshot(cached, true, true);
      }
      if (error instanceof ThreatFeedError) throw error;
      throw new ThreatFeedError('aggregation_failed', 502);
    } finally {
      controller.abort();
    }
  }

  function health() {
    return { cacheAge: latestRefresh === null ? null : Math.max(0, now() - latestRefresh), metrics: { ...metrics, inFlight: inFlight.size } };
  }

  return { get, health };
}

module.exports = { createThreatFeed };
