const { isPrivateOrBogon } = require('./ip-address');
const { SOURCE_STATUS_OK, clampNumber, mapClassificationToType, normalizeSourceStatus, calculateThreatScore, normalizeThreatRecord, finalizeAttacks } = require('./threat-scoring');

const OTX_FALLBACK_IPS = [
  '185.220.101.1',
  '45.95.147.229',
  '89.248.165.198',
  '146.70.138.17',
  '193.56.29.221',
  '5.188.206.43',
  '45.129.33.42',
  '91.134.14.24',
];

const ENRICHMENT_TTL_MS = 30 * 60 * 1000;
const ENRICHMENT_CONCURRENCY = 4;
const MAX_CANDIDATE_IPS = 12;
const ENRICHMENT_CACHE_MAX = 500;

function dedupeByIp(entries) {
  const seen = new Set();
  return entries.filter((entry) => {
    const ip = entry?.ipAddress;
    if (!ip || seen.has(ip)) return false;
    seen.add(ip);
    return true;
  });
}

async function mapWithConcurrency(items, limit, worker) {
  const results = new Array(items.length);
  let cursor = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (cursor < items.length) {
      const index = cursor;
      cursor += 1;
      try {
        results[index] = { status: 'fulfilled', value: await worker(items[index], index) };
      } catch (reason) {
        results[index] = { status: 'rejected', reason };
      }
    }
  });
  await Promise.all(runners);
  return results;
}

function createThreatAggregator({ providers, sensor, applyOptionalAiLayer, aiTopN, abuseRefreshMs, now = Date.now }) {
  let abuseBlacklistCache = { entries: [], fetchedAt: 0 };
  let abuseRotationOffset = 0;
  let pendingBlacklist = null;
  const enrichmentCache = new Map();
  const pendingEnrichment = new Map();

  function readEnrichmentCache(key) {
    const entry = enrichmentCache.get(key);
    if (!entry) return null;
    if (now() - entry.at > ENRICHMENT_TTL_MS) {
      enrichmentCache.delete(key);
      return null;
    }
    return entry;
  }

  function writeEnrichmentCache(key, value) {
    enrichmentCache.delete(key);
    enrichmentCache.set(key, { ...value, at: now() });
    while (enrichmentCache.size > ENRICHMENT_CACHE_MAX) {
      enrichmentCache.delete(enrichmentCache.keys().next().value);
    }
  }

  async function collectAbuseIps() {
    if (!providers.hasBlacklist) return { ips: [], reason: 'disabled' };

    const cacheFresh = abuseBlacklistCache.entries.length > 0
      && (now() - abuseBlacklistCache.fetchedAt) < abuseRefreshMs;
    let reason = 'cached';

    if (!cacheFresh) {
      if (!pendingBlacklist) {
        pendingBlacklist = providers.fetchAbuseBlacklist()
          .then((blacklist) => {
            if (blacklist.ok) abuseBlacklistCache = { entries: blacklist.entries, fetchedAt: now() };
            return blacklist;
          })
          .finally(() => { pendingBlacklist = null; });
      }
      reason = (await pendingBlacklist).reason;
    }

    // Stale data beats hardcoded demo IPs when the provider is exhausted or failing.
    const pool = dedupeByIp(abuseBlacklistCache.entries)
      .filter((entry) => !isPrivateOrBogon(entry?.ipAddress))
      .sort((a, b) => Number(b.abuseConfidenceScore || 0) - Number(a.abuseConfidenceScore || 0));
    if (pool.length === 0) return { ips: [], reason };

    // Slide a window over the pool so successive cycles surface different IPs without random discards.
    const size = Math.min(MAX_CANDIDATE_IPS, pool.length);
    const candidates = Array.from({ length: size }, (_, i) => pool[(abuseRotationOffset + i) % pool.length]);
    abuseRotationOffset = (abuseRotationOffset + Math.max(1, Math.floor(size / 3))) % pool.length;

    const abuseMap = {};
    for (const entry of candidates) {
      abuseMap[entry.ipAddress] = {
        abuseScore: Number(entry.abuseConfidenceScore || 0),
        countryCode: String(entry.countryCode || '').toUpperCase(),
      };
    }
    return { ips: candidates.map((e) => e.ipAddress), abuseMap, reason };
  }

  function collectFallbackSeedIps() {
    return OTX_FALLBACK_IPS
      .filter((ip) => ip && typeof ip === 'string' && !isPrivateOrBogon(ip))
      .slice(0, 8);
  }

  function enrichIp(ip, abuseEntry) {
    const key = `${ip}|${abuseEntry?.countryCode || ''}`;
    const cached = readEnrichmentCache(key);
    if (cached) return cached;
    // Failed lookups can be retried on the next cycle. Concurrent cycles share one lookup.
    let pending = pendingEnrichment.get(key);
    if (!pending) {
      pending = providers.enrichIp(ip, abuseEntry)
        .then((result) => {
          if (result.geo) writeEnrichmentCache(key, result);
          return result;
        })
        .finally(() => pendingEnrichment.delete(key));
      pendingEnrichment.set(key, pending);
    }
    return pending;
  }

  async function aggregateThreats(mode, threshold) {
    const abuseResult = await collectAbuseIps();
    const abuseMap = abuseResult.abuseMap || {};
    let allIps = (abuseResult.ips || []).filter((ip) => !isPrivateOrBogon(ip));

    let degraded = false;
    let degradedReason = null;
    if (allIps.length === 0) {
      allIps = collectFallbackSeedIps();
      degraded = true;
      degradedReason = abuseResult.reason || 'no-abuse-data';
    }

    if (allIps.length === 0) {
      return { attacks: [], sourcesUsed: [], degraded: true, degradedReason: degradedReason || 'no-candidates' };
    }

    const enrichSettled = await mapWithConcurrency(allIps, ENRICHMENT_CONCURRENCY, (ip) => enrichIp(ip, abuseMap[ip]));

    const ruleThreats = [];
    const sourcesUsedSet = new Set();
    allIps.forEach((ip, index) => {
      const settled = enrichSettled[index];
      const enrichment = settled?.status === 'fulfilled' ? settled.value : { otx: null, shodan: null, geo: null };
      const abuse = abuseMap[ip] || null;
      const { otx, shodan, geo } = enrichment;

      const sourceStatus = normalizeSourceStatus(
        {
          abuseipdb: abuse ? SOURCE_STATUS_OK : providers.getProviderBaselineSourceStatus('abuseipdb'),
          otx: otx ? SOURCE_STATUS_OK : providers.getProviderBaselineSourceStatus('otx'),
          shodan: shodan ? SOURCE_STATUS_OK : providers.getProviderBaselineSourceStatus('shodan'),
        },
        {
          abuseScore: abuse ? abuse.abuseScore : null,
          otxHits: otx ? otx.otxHits : null,
          portExposure: shodan ? shodan.portExposure : null,
        }
      );

      const scoring = calculateThreatScore(
        {
          abuseScore: abuse ? abuse.abuseScore : 0,
          otxHits: otx ? otx.otxHits : 0,
          portExposure: shodan ? shodan.portExposure : 0,
        },
        sourceStatus
      );

      const sourcesUsed = [];
      if (abuse) sourcesUsed.push('abuseipdb');
      if (otx) sourcesUsed.push('otx');
      if (shodan) sourcesUsed.push('shodan');
      sourcesUsed.forEach((source) => sourcesUsedSet.add(source));

      const ruleThreat = normalizeThreatRecord(sensor, {
        ipAddress: ip,
        geo,
        type: mapClassificationToType(scoring.classification),
        score: scoring.score,
        classification: scoring.classification,
        signals: scoring.signals,
        sources: sourceStatus,
        timestamp: now(),
        provider: sourcesUsed.length > 0 ? sourcesUsed.join('+') : 'seed',
      });
      if (ruleThreat) ruleThreats.push(ruleThreat);
    });

    const topThreatIndexSet = new Set(
      ruleThreats
        .map((threat, index) => ({ index, score: clampNumber(threat?.score, 0, 100, 0) }))
        .sort((a, b) => b.score - a.score)
        .slice(0, aiTopN)
        .map((item) => item.index)
    );

    const attacks = [];
    for (let index = 0; index < ruleThreats.length; index += 1) {
      const threatWithAi = await applyOptionalAiLayer(ruleThreats[index], mode, threshold, {
        eligibleForTopN: topThreatIndexSet.has(index),
        explicitRequest: false,
      });
      if (threatWithAi) attacks.push(threatWithAi);
    }

    return {
      attacks: finalizeAttacks(attacks),
      sourcesUsed: [...sourcesUsedSet],
      degraded,
      degradedReason,
    };
  }

  return aggregateThreats;
}

module.exports = { createThreatAggregator };
