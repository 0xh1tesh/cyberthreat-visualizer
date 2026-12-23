const { createQuotaMonitor } = require('./provider-quotas');
const fs = require('node:fs');
const net = require('node:net');
const path = require('node:path');
const { isPrivateOrBogon } = require('./ip-address');
const { fetchWithTimeout, isProviderTimeoutError } = require('./upstream-http');
const { toNonNegativeNumber, SOURCE_STATUS_OK, SOURCE_STATUS_FAILED, SOURCE_STATUS_RATE_LIMITED, SOURCE_STATUS_UNAUTHORIZED } = require('./threat-scoring');

const COUNTRY_CODE_MAP = {
  US: 'United States',
  GB: 'United Kingdom',
  DE: 'Germany',
  FR: 'France',
  JP: 'Japan',
  AU: 'Australia',
  CA: 'Canada',
  IN: 'India',
  BR: 'Brazil',
  KR: 'South Korea',
  NL: 'Netherlands',
  SG: 'Singapore',
  CN: 'China',
  RU: 'Russia',
  ES: 'Spain',
  IT: 'Italy',
  PT: 'Portugal',
  PL: 'Poland',
  VN: 'Vietnam',
  CO: 'Colombia',
  IE: 'Ireland',
  UA: 'Ukraine',
};

const COUNTRY_COORDS = {
  'United States': { lat: 38.9072, lng: -77.0369 },
  'United Kingdom': { lat: 51.5074, lng: -0.1278 },
  Germany: { lat: 52.52, lng: 13.405 },
  France: { lat: 48.8566, lng: 2.3522 },
  Japan: { lat: 35.6895, lng: 139.6917 },
  Australia: { lat: -33.8688, lng: 151.2093 },
  Canada: { lat: 43.6532, lng: -79.3832 },
  India: { lat: 28.6139, lng: 77.209 },
  Brazil: { lat: -23.5505, lng: -46.6333 },
  'South Korea': { lat: 37.5665, lng: 126.978 },
  Netherlands: { lat: 52.3676, lng: 4.9041 },
  Singapore: { lat: 1.3521, lng: 103.8198 },
  China: { lat: 39.9042, lng: 116.4074 },
  Russia: { lat: 55.7558, lng: 37.6173 },
  Spain: { lat: 40.4168, lng: -3.7038 },
  Italy: { lat: 41.9028, lng: 12.4964 },
  Portugal: { lat: 38.7223, lng: -9.1393 },
  Poland: { lat: 52.2297, lng: 21.0122 },
  Vietnam: { lat: 21.0278, lng: 105.8342 },
  Colombia: { lat: 4.711, lng: -74.0721 },
  Ireland: { lat: 53.3498, lng: -6.2603 },
  Ukraine: { lat: 50.4501, lng: 30.5234 },
};

let regionNameFormatter = null;
try {
  regionNameFormatter = new Intl.DisplayNames(['en'], { type: 'region' });
} catch {
  regionNameFormatter = null;
}

function toCountryName(code) {
  if (!code || typeof code !== 'string') return null;
  const normalized = code.trim().toUpperCase();
  if (COUNTRY_CODE_MAP[normalized]) return COUNTRY_CODE_MAP[normalized];
  if (regionNameFormatter) {
    const intlName = regionNameFormatter.of(normalized);
    if (intlName && intlName !== normalized) return intlName;
  }
  return normalized;
}

function getCountryCoords(countryName) {
  return COUNTRY_COORDS[countryName] || null;
}

function getOtxHits(otxData) {
  const pulseCount = Number(otxData?.pulse_info?.count || 0);
  const pulseListCount = Array.isArray(otxData?.pulse_info?.pulses)
    ? otxData.pulse_info.pulses.length
    : 0;
  return Math.max(toNonNegativeNumber(pulseCount), toNonNegativeNumber(pulseListCount));
}

function parseLoc(loc) {
  if (!loc || typeof loc !== 'string' || !loc.includes(',')) return null;
  const [latStr, lngStr] = loc.split(',');
  const lat = parseFloat(latStr);
  const lng = parseFloat(lngStr);
  if (Number.isNaN(lat) || Number.isNaN(lng)) return null;
  return { lat, lng };
}

const REQUEST_TIMEOUT_MS = 4500;
const ABUSE_DAILY_SAFE_THRESHOLD = 4;

function createThreatProviders({
  abuseKey: ABUSE_KEY, ipinfoKey: IPINFO_KEY, otxKey: OTX_KEY, shodanKey: SHODAN_KEY,
  usageFile = path.join(__dirname, '.usage.json'),
  timeoutMs = REQUEST_TIMEOUT_MS,
}) {
  const quotas = createQuotaMonitor({ ipinfoKey: IPINFO_KEY, shodanKey: SHODAN_KEY, timeoutMs });
  const quotaSnapshot = () => ({
    abuseipdb: { ...quotas.snapshot('abuseipdb'), localLimit: ABUSE_DAILY_SAFE_THRESHOLD },
    shodan: quotas.snapshot('shodan'), ipinfo: quotas.snapshot('ipinfo'), otx: quotas.snapshot('otx'),
  });
  const ENABLE_ABUSE = !!ABUSE_KEY;
  const ENABLE_IPINFO = !!IPINFO_KEY;
  const ENABLE_OTX = true; // allow keyless
  const ENABLE_SHODAN = !!SHODAN_KEY;

  const PROVIDER_STATUS = {
    abuseipdb: ENABLE_ABUSE ? SOURCE_STATUS_OK : 'missing_key',
    otx: ENABLE_OTX ? (OTX_KEY ? SOURCE_STATUS_OK : 'public') : 'disabled',
    shodan: ENABLE_SHODAN ? SOURCE_STATUS_OK : 'missing_key',
    ipinfo: ENABLE_IPINFO ? SOURCE_STATUS_OK : 'missing_key',
  };

  const PROVIDER_OUTAGE_GRACE_MS = 5 * 60 * 1000;
  const PROVIDER_LAST_OK_AT = { abuseipdb: 0, otx: 0, shodan: 0, ipinfo: 0 };

  function setProviderStatus(provider, status) {
    if (!provider || !Object.prototype.hasOwnProperty.call(PROVIDER_STATUS, provider)) return;
    const current = PROVIDER_STATUS[provider];
    if (current === 'missing_key' || current === 'disabled') return;
    if (status === SOURCE_STATUS_OK) PROVIDER_LAST_OK_AT[provider] = Date.now();
    // Concurrent per-IP lookups report independently; a lone failure must not mask recent successes.
    if (status === SOURCE_STATUS_FAILED && Date.now() - PROVIDER_LAST_OK_AT[provider] < PROVIDER_OUTAGE_GRACE_MS) return;
    if (current === status) return;
    PROVIDER_STATUS[provider] = status;
  }

  function getProviderStatus(provider) {
    if (!provider || !Object.prototype.hasOwnProperty.call(PROVIDER_STATUS, provider)) return 'unknown';
    return PROVIDER_STATUS[provider] || 'unknown';
  }

  function getProviderHealthLabel(provider) {
    const status = getProviderStatus(provider);
    if (status === SOURCE_STATUS_RATE_LIMITED) return 'rate_limited';
    if (status === SOURCE_STATUS_UNAUTHORIZED) return 'unauthorized';
    if (status === SOURCE_STATUS_FAILED) return 'offline';
    if (status === 'missing_key') return 'missing_key';
    if (status === 'disabled') return 'disabled';
    if (status === 'public') return 'enabled_public';
    return 'enabled';
  }

  function getProviderBaselineSourceStatus(provider) {
    const status = getProviderStatus(provider);
    if (status === SOURCE_STATUS_RATE_LIMITED) return SOURCE_STATUS_RATE_LIMITED;
    if (status === SOURCE_STATUS_UNAUTHORIZED) return SOURCE_STATUS_UNAUTHORIZED;
    return SOURCE_STATUS_FAILED;
  }

  let usage = loadPersistedUsage() || {
    dayKey: getDayKey(),
    abuseipdb: 0,
    otx: 0,
    shodan: 0,
    ipinfo: 0,
  };

  const warnedKeys = new Set();

  function getDayKey() {
    return new Date().toISOString().slice(0, 10);
  }

  function loadPersistedUsage() {
    if (!usageFile) return null;
    try {
      const parsed = JSON.parse(fs.readFileSync(usageFile, 'utf8'));
      if (parsed && parsed.dayKey === getDayKey()) {
        return {
          dayKey: parsed.dayKey,
          abuseipdb: Number(parsed.abuseipdb) || 0,
          otx: Number(parsed.otx) || 0,
          shodan: Number(parsed.shodan) || 0,
          ipinfo: Number(parsed.ipinfo) || 0,
        };
      }
    } catch {
      // no persisted usage yet
    }
    return null;
  }

  function persistUsage() {
    if (!usageFile) return;
    try {
      fs.writeFileSync(usageFile, JSON.stringify(usage));
    } catch (err) {
      console.warn('[Usage] could not persist counters:', err.code || err.message);
    }
  }

  function resetUsageIfNeeded() {
    const today = getDayKey();
    if (usage.dayKey !== today) {
      usage = {
        dayKey: today,
        abuseipdb: 0,
        otx: 0,
        shodan: 0,
        ipinfo: 0,
      };
      persistUsage();
    }
  }

  function incrementUsage(provider) {
    resetUsageIfNeeded();
    if (Object.prototype.hasOwnProperty.call(usage, provider)) {
      usage[provider] += 1;
      persistUsage();
    }
  }

  function warnMissingKeyOnce(provider, envName) {
    if (!warnedKeys.has(provider)) {
      warnedKeys.add(provider);
      console.warn(`Missing ${envName} key — skipping ${provider} provider`);
    }
  }

  const PROVIDER_FAILURE_CATEGORIES = {
    TIMEOUT: 'timeout',
    RATE_LIMIT: 'rate_limit',
    HTTP_ERROR: 'http_error',
    NETWORK_ERROR: 'network_error',
    UNAVAILABLE: 'unavailable',
  };


  function httpStatus(code) {
    if (code === 429) return SOURCE_STATUS_RATE_LIMITED;
    if (code === 401 || code === 403) return SOURCE_STATUS_UNAUTHORIZED;
    return SOURCE_STATUS_FAILED;
  }

  function getProviderHttpFailureCategory(statusCode) {
    return Number(statusCode) === 429
      ? PROVIDER_FAILURE_CATEGORIES.RATE_LIMIT
      : PROVIDER_FAILURE_CATEGORIES.HTTP_ERROR;
  }

  function getProviderErrorCategory(err) {
    return isProviderTimeoutError(err)
      ? PROVIDER_FAILURE_CATEGORIES.TIMEOUT
      : PROVIDER_FAILURE_CATEGORIES.NETWORK_ERROR;
  }

  function logProviderFailure(provider, { category, status, reason }) {
    console.warn('[Threat provider]', { provider, category, status, reason });
  }

  async function requestProvider(url, options, provider) {
    const response = await fetchWithTimeout(url, { ...options, redirect: 'error' }, timeoutMs);
    if (provider === 'abuseipdb' || provider === 'otx') quotas.observe(provider, response.headers);
    if (response.ok) incrementUsage(provider);
    return response;
  }

  function warnMissingKeys() {
    if (!ENABLE_ABUSE) warnMissingKeyOnce('abuseipdb', 'ABUSEIPDB_API_KEY');
    if (!ENABLE_SHODAN) warnMissingKeyOnce('shodan', 'SHODAN_API_KEY');
    if (!ENABLE_IPINFO) warnMissingKeyOnce('ipinfo', 'IPINFO_API_KEY');
  }

  function usageSnapshot() {
    resetUsageIfNeeded();
    const { abuseipdb, otx, shodan, ipinfo } = usage;
    return { abuseipdb, otx, shodan, ipinfo };
  }

  async function fetchAbuseBlacklist() {
    if (!ABUSE_KEY) return { ok: false, reason: 'missing-key', entries: [] };
    resetUsageIfNeeded();
    if (usage.abuseipdb >= ABUSE_DAILY_SAFE_THRESHOLD) {
      return { ok: false, reason: 'daily-threshold', entries: [] };
    }

    try {
      const response = await requestProvider(
        'https://api.abuseipdb.com/api/v2/blacklist?limit=25&confidenceMinimum=65',
        {
          headers: {
            Key: ABUSE_KEY,
            Accept: 'application/json',
          },
        },
        'abuseipdb'
      );

      if (!response.ok) {
        setProviderStatus('abuseipdb', httpStatus(response.status));
        logProviderFailure('abuseipdb', {
          category: getProviderHttpFailureCategory(response.status),
          status: response.status,
          reason: 'blacklist_fetch_failed',
        });
        return {
          ok: false,
          reason: response.status === 429 ? 'rate-limited' : `http-${response.status}`,
          entries: [],
        };
      }

      const json = await response.json();
      const entries = Array.isArray(json?.data) ? json.data : [];
      setProviderStatus('abuseipdb', SOURCE_STATUS_OK);
      return { ok: entries.length > 0, reason: entries.length > 0 ? 'ok' : 'empty', entries };
    } catch (err) {
      setProviderStatus('abuseipdb', SOURCE_STATUS_FAILED);
      logProviderFailure('abuseipdb', {
        category: getProviderErrorCategory(err),
        reason: 'blacklist_fetch_exception',
      });
      return { ok: false, reason: 'error', entries: [] };
    }
  }

  async function fetchOtxGeneral(ipAddress) {
    if (!ipAddress || isPrivateOrBogon(ipAddress)) return null;

    try {
      const headers = {
        Accept: 'application/json',
      };
      if (OTX_KEY) {
        headers['X-OTX-API-KEY'] = OTX_KEY;
      }

      const response = await requestProvider(
        `https://otx.alienvault.com/api/v1/indicators/${net.isIP(ipAddress) === 6 ? 'IPv6' : 'IPv4'}/${encodeURIComponent(ipAddress)}/general`,
        { headers },
        'otx'
      );

      if (response.status === 404) {
        setProviderStatus('otx', SOURCE_STATUS_OK);
        return null;
      }

      if (!response.ok) {
        logProviderFailure('otx', {
          category: getProviderHttpFailureCategory(response.status),
          status: response.status,
            reason: 'general_lookup_failed',
        });
        setProviderStatus('otx', httpStatus(response.status));
        return null;
      }
      const json = await response.json();
      setProviderStatus('otx', SOURCE_STATUS_OK);
      return json && typeof json === 'object' ? json : null;
    } catch (err) {
      setProviderStatus('otx', SOURCE_STATUS_FAILED);
      logProviderFailure('otx', {
        category: getProviderErrorCategory(err),
        reason: 'general_lookup_exception',
      });
      return null;
    }
  }

  async function fetchShodanHost(ipAddress) {
    if (!SHODAN_KEY) return null;
    if (!ipAddress || isPrivateOrBogon(ipAddress)) return null;

    try {
      const response = await requestProvider(
        `https://api.shodan.io/shodan/host/${encodeURIComponent(ipAddress)}?key=${encodeURIComponent(SHODAN_KEY)}`,
        {
          headers: {
            Accept: 'application/json',
          },
        },
        'shodan'
      );
      if (response.status === 404) {
        setProviderStatus('shodan', SOURCE_STATUS_OK);
        return null;
      }
      if (!response.ok) {
        setProviderStatus('shodan', httpStatus(response.status));
        return null;
      }
      const json = await response.json();
      setProviderStatus('shodan', SOURCE_STATUS_OK);
      return json && typeof json === 'object' ? json : null;
    } catch (err) {
      setProviderStatus('shodan', SOURCE_STATUS_FAILED);
      logProviderFailure('shodan', {
        category: getProviderErrorCategory(err),
        reason: 'host_lookup_exception',
      });
      return null;
    }
  }

  async function fetchIpInfo(ipAddress) {
    if (!ENABLE_IPINFO) return null;
    if (!IPINFO_KEY) return null;
    if (!ipAddress || isPrivateOrBogon(ipAddress)) return null;

    try {
      const response = await requestProvider(
        `https://ipinfo.io/${encodeURIComponent(ipAddress)}/json`,
        { headers: { Authorization: `Bearer ${IPINFO_KEY}`, Accept: 'application/json' } },
        'ipinfo'
      );
      if (!response.ok) {
        setProviderStatus('ipinfo', httpStatus(response.status));
        logProviderFailure('ipinfo', {
          category: getProviderHttpFailureCategory(response.status),
          status: response.status,
            reason: 'geo_lookup_failed',
        });
        return null;
      }
      const json = await response.json();
      setProviderStatus('ipinfo', SOURCE_STATUS_OK);
      return json && typeof json === 'object' ? json : null;
    } catch (err) {
      setProviderStatus('ipinfo', SOURCE_STATUS_FAILED);
      logProviderFailure('ipinfo', {
        category: getProviderErrorCategory(err),
        reason: 'geo_lookup_exception',
      });
      return null;
    }
  }

  async function resolveGeo(ipAddress, fallback = {}) {
    const geo = await fetchIpInfo(ipAddress);
    const fromIpInfo = parseLoc(geo?.loc);
    if (fromIpInfo) {
      const countryCode = String(geo.country || '').toUpperCase();
      const countryName = toCountryName(countryCode) || fallback.countryName || 'Unknown';
      return {
        sourceLat: fromIpInfo.lat,
        sourceLng: fromIpInfo.lng,
        sourceCountry: countryName,
        sourceCountryCode: countryCode || fallback.countryCode || '',
        sourceCity: geo.city || fallback.city || 'Unknown',
        sourceRegion: geo.region || fallback.region || 'Unknown',
      };
    }

    const shodanLat = fallback?.lat;
    const shodanLng = fallback?.lng;
    if (Number.isFinite(shodanLat) && Number.isFinite(shodanLng)) {
      return {
        sourceLat: shodanLat,
        sourceLng: shodanLng,
        sourceCountry: fallback.countryName || 'Unknown',
        sourceCountryCode: fallback.countryCode || '',
        sourceCity: fallback.city || 'Unknown',
        sourceRegion: fallback.region || 'Unknown',
      };
    }

    if (fallback.countryCode || fallback.countryName) {
      const countryName = fallback.countryName || toCountryName(fallback.countryCode);
      const coords = countryName ? getCountryCoords(countryName) : null;
      if (countryName && coords) {
        return {
          sourceLat: coords.lat,
          sourceLng: coords.lng,
          sourceCountry: countryName,
          sourceCountryCode: fallback.countryCode || '',
          sourceCity: fallback.city || 'Unknown',
          sourceRegion: fallback.region || 'Unknown',
        };
      }
    }

    return null;
  }

  async function enrichIpFromOtx(ipAddress) {
    const otxData = await fetchOtxGeneral(ipAddress);
    if (!otxData) return null;
    return {
      otxHits: getOtxHits(otxData),
      countryCode: String(otxData?.country_code || '').toUpperCase(),
    };
  }

  async function enrichIpFromShodan(ipAddress) {
    const shodanData = await fetchShodanHost(ipAddress);
    if (!shodanData) return null;
    return {
      portExposure: Array.isArray(shodanData?.ports) ? shodanData.ports.length : 0,
      countryCode: String(shodanData?.country_code || '').toUpperCase(),
      countryName: shodanData?.country_name || null,
      lat: Number(shodanData?.latitude),
      lng: Number(shodanData?.longitude),
      city: shodanData?.city || 'Unknown',
      region: shodanData?.region_code || 'Unknown',
    };
  }

  async function enrichIp(ip, abuseEntry) {
    const [otxSettled, shodanSettled] = await Promise.allSettled([
      ENABLE_OTX ? enrichIpFromOtx(ip) : Promise.resolve(null),
      ENABLE_SHODAN ? enrichIpFromShodan(ip) : Promise.resolve(null),
    ]);
    const otx = otxSettled.status === 'fulfilled' ? otxSettled.value : null;
    const shodan = shodanSettled.status === 'fulfilled' ? shodanSettled.value : null;

    const geoFallback = {};
    const abuseCode = abuseEntry?.countryCode;
    if (abuseCode) {
      geoFallback.countryCode = abuseCode;
      geoFallback.countryName = toCountryName(abuseCode);
    }
    if (otx?.countryCode && !geoFallback.countryCode) {
      geoFallback.countryCode = otx.countryCode;
      geoFallback.countryName = toCountryName(otx.countryCode);
    }
    if (shodan) {
      if (!geoFallback.countryCode && shodan.countryCode) {
        geoFallback.countryCode = shodan.countryCode;
        geoFallback.countryName = shodan.countryName || toCountryName(shodan.countryCode);
      }
      if (Number.isFinite(shodan.lat) && Number.isFinite(shodan.lng)) {
        geoFallback.lat = shodan.lat;
        geoFallback.lng = shodan.lng;
      }
      geoFallback.city = shodan.city || geoFallback.city;
      geoFallback.region = shodan.region || geoFallback.region;
    }

    const geo = await resolveGeo(ip, geoFallback);
    return { otx, shodan, geo };
  }

  function resolveActiveSources() {
    resetUsageIfNeeded();
    const active = [];
    if (ENABLE_ABUSE && usage.abuseipdb < ABUSE_DAILY_SAFE_THRESHOLD) active.push('abuseipdb');
    if (ENABLE_OTX) active.push('otx');
    if (ENABLE_SHODAN) active.push('shodan');
    return active;
  }

  return {
    quotaSnapshot, refreshQuotas: quotas.refresh,
    hasBlacklist: ENABLE_ABUSE, fetchAbuseBlacklist, enrichIp, getProviderHealthLabel,
    getProviderBaselineSourceStatus, resolveActiveSources, usageSnapshot, warnMissingKeys,
  };
}

module.exports = { createThreatProviders };
