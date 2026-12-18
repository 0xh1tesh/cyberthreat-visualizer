const { isPrivateOrBogon } = require('./ip-address');

const SOURCE_STATUS_OK = 'ok';
const SOURCE_STATUS_FAILED = 'failed';
const SOURCE_STATUS_RATE_LIMITED = 'rate_limited';
const SOURCE_STATUS_UNAUTHORIZED = 'unauthorized';
const SOURCE_STATUS_VALUES = new Set([
  SOURCE_STATUS_OK,
  SOURCE_STATUS_FAILED,
  SOURCE_STATUS_RATE_LIMITED,
  SOURCE_STATUS_UNAUTHORIZED,
]);

const COLOR_MAP = {
  DDoS: '#ff4757',
  Malware: '#ffa502',
  Scan: '#2ed573',
};

const THREAT_CLASSIFICATION = {
  DDOS: 'DDOS',
  MALWARE: 'MALWARE',
  SCAN: 'SCAN',
  LOW: 'LOW',
};

const CLASSIFICATION_TO_TYPE = {
  [THREAT_CLASSIFICATION.DDOS]: 'DDoS',
  [THREAT_CLASSIFICATION.MALWARE]: 'Malware',
  [THREAT_CLASSIFICATION.SCAN]: 'Scan',
  [THREAT_CLASSIFICATION.LOW]: 'Scan',
};

function clampNumber(value, min, max, fallback = 0) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) return fallback;
  return Math.min(max, Math.max(min, numeric));
}

function toNonNegativeNumber(value) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric) || numeric < 0) return 0;
  return numeric;
}

function normalizePortExposureScore(portExposure) {
  return clampNumber(toNonNegativeNumber(portExposure) * 10, 0, 100, 0);
}

const CLASSIFICATION_SCORE_BANDS = {
  [THREAT_CLASSIFICATION.DDOS]: { min: 75, max: 100 },
  [THREAT_CLASSIFICATION.MALWARE]: { min: 50, max: 74.99 },
  [THREAT_CLASSIFICATION.SCAN]: { min: 30, max: 49.99 },
  [THREAT_CLASSIFICATION.LOW]: { min: 0, max: 29.99 },
};

function classifyFromScore(score) {
  const safeScore = clampNumber(score, 0, 100, 0);
  if (safeScore >= 75) return THREAT_CLASSIFICATION.DDOS;
  if (safeScore >= 50) return THREAT_CLASSIFICATION.MALWARE;
  if (safeScore >= 30) return THREAT_CLASSIFICATION.SCAN;
  return THREAT_CLASSIFICATION.LOW;
}

function mapClassificationToType(classification) {
  const normalized = String(classification || '').toUpperCase();
  return CLASSIFICATION_TO_TYPE[normalized] || CLASSIFICATION_TO_TYPE[THREAT_CLASSIFICATION.LOW];
}

const SIGNAL_WEIGHTS = {
  abuseScore: 0.4,
  otxHits: 0.3,
  portExposure: 0.3,
};

const SOURCE_SIGNAL_KEYS = {
  abuseipdb: 'abuseScore',
  otx: 'otxHits',
  shodan: 'portExposure',
};

const SOURCE_WEIGHTS = {
  abuseipdb: SIGNAL_WEIGHTS.abuseScore,
  otx: SIGNAL_WEIGHTS.otxHits,
  shodan: SIGNAL_WEIGHTS.portExposure,
};

function isSignalPresent(value) {
  return value !== null && value !== undefined;
}

function normalizeSourceStatus(sourceStatus = {}, signals = {}) {
  const normalizeStatus = (value) => {
    const normalized = String(value || '').trim().toLowerCase();
    if (SOURCE_STATUS_VALUES.has(normalized)) return normalized;
    return null;
  };

  const resolveStatus = (sourceKey, signalKey) => {
    const explicitStatus = normalizeStatus(sourceStatus[sourceKey]);
    if (explicitStatus) return explicitStatus;
    return isSignalPresent(signals[signalKey]) ? 'ok' : 'failed';
  };

  return {
    abuseipdb: resolveStatus('abuseipdb', SOURCE_SIGNAL_KEYS.abuseipdb),
    otx: resolveStatus('otx', SOURCE_SIGNAL_KEYS.otx),
    shodan: resolveStatus('shodan', SOURCE_SIGNAL_KEYS.shodan),
  };
}

function getAvailableSources(sourceStatus = {}) {
  return Object.entries(sourceStatus)
    .filter((entry) => entry[1] === 'ok')
    .map((entry) => entry[0]);
}

function getActiveWeightFromSources(availableSources = []) {
  return Number(
    availableSources
      .reduce((sum, source) => sum + (SOURCE_WEIGHTS[source] || 0), 0)
      .toFixed(2)
  );
}

function calculateThreatScore(signals = {}, sourceStatus = {}) {
  const normalizedSourceStatus = normalizeSourceStatus(sourceStatus, signals);
  const availableSources = getAvailableSources(normalizedSourceStatus);
  const missingSources = Object.keys(SOURCE_SIGNAL_KEYS).filter(
    (source) => !availableSources.includes(source)
  );

  const abuseScoreValue = clampNumber(signals.abuseScore ?? 0, 0, 100, 0);
  const otxHitsValue = toNonNegativeNumber(signals.otxHits ?? 0);
  const portExposureValue = toNonNegativeNumber(signals.portExposure ?? 0);

  const otxNormalized = clampNumber(otxHitsValue * 10, 0, 100, 0);
  const portNormalized = normalizePortExposureScore(portExposureValue);

  let rawScore = 0;

  if (normalizedSourceStatus.abuseipdb === 'ok') {
    rawScore += SIGNAL_WEIGHTS.abuseScore * abuseScoreValue;
  }
  if (normalizedSourceStatus.otx === 'ok') {
    rawScore += SIGNAL_WEIGHTS.otxHits * otxNormalized;
  }
  if (normalizedSourceStatus.shodan === 'ok') {
    rawScore += SIGNAL_WEIGHTS.portExposure * portNormalized;
  }

  const activeWeight = getActiveWeightFromSources(availableSources);
  const normalizedScore = activeWeight > 0
    ? clampNumber(Number((rawScore / activeWeight).toFixed(2)), 0, 100, 0)
    : 0;

  const classification = classifyFromScore(normalizedScore);

  return {
    score: normalizedScore,
    classification,
    signals: {
      abuseScore: abuseScoreValue,
      otxHits: otxHitsValue,
      portExposure: portExposureValue,
      otxScore: otxNormalized,
      portExposureScore: portNormalized,
      usedSources: [...availableSources],
      sourcesUsed: [...availableSources],
      missingSources,
      availableSources: [...availableSources],
      sourceStatus: normalizedSourceStatus,
      activeWeight,
    },
  };
}

function normalizeIntensity(score = 50) {
  return Math.min(10, Math.max(1, Math.round((Number(score) || 50) / 10)));
}

// Attack destinations are not observable from the feeds; every arc terminates at one neutral monitoring node.

function normalizeThreatRecord(target, {
  ipAddress,
  geo,
  type,
  score,
  classification,
  signals,
  sources,
  timestamp,
  provider,
}) {
  if (!geo) return null;
  if (isPrivateOrBogon(ipAddress)) return null;
  if (!Number.isFinite(geo.sourceLat) || !Number.isFinite(geo.sourceLng)) return null;
  if (!geo.sourceCountry) return null;

  const safeScore = clampNumber(score, 0, 100, 0);
  const resolvedClassification = classifyFromScore(safeScore);
  const resolvedType = type || mapClassificationToType(classification || resolvedClassification);
  const intensity = normalizeIntensity(safeScore);
  const resolvedSourceStatus = normalizeSourceStatus(
    sources || signals?.sourceStatus || {},
    signals || {}
  );
  const availableSources = getAvailableSources(resolvedSourceStatus);
  const missingSources = Object.keys(SOURCE_SIGNAL_KEYS).filter(
    (source) => !availableSources.includes(source)
  );

  const fallbackSignals = {
    abuseScore: 0,
    otxHits: 0,
    portExposure: 0,
    otxScore: 0,
    portExposureScore: 0,
    usedSources: [...availableSources],
    sourcesUsed: [...availableSources],
    availableSources: [...availableSources],
    missingSources,
    sourceStatus: resolvedSourceStatus,
    activeWeight: getActiveWeightFromSources(availableSources),
  };

  const resolvedSignals = signals
    ? {
      ...signals,
      abuseScore: clampNumber(signals.abuseScore ?? 0, 0, 100, 0),
      otxHits: toNonNegativeNumber(signals.otxHits ?? 0),
      portExposure: toNonNegativeNumber(signals.portExposure ?? 0),
      usedSources: Array.isArray(signals.usedSources) ? signals.usedSources : [...availableSources],
      sourcesUsed: Array.isArray(signals.sourcesUsed)
        ? signals.sourcesUsed
        : Array.isArray(signals.usedSources)
          ? signals.usedSources
          : [...availableSources],
      availableSources: Array.isArray(signals.availableSources) ? signals.availableSources : [...availableSources],
      missingSources: Array.isArray(signals.missingSources) ? signals.missingSources : missingSources,
      sourceStatus: resolvedSourceStatus,
      activeWeight: Number.isFinite(Number(signals.activeWeight))
        ? Number(signals.activeWeight)
        : getActiveWeightFromSources(availableSources),
    }
    : fallbackSignals;

  return {
    id: `ip-${ipAddress}`,
    sourceLat: geo.sourceLat,
    sourceLng: geo.sourceLng,
    sourceCountry: geo.sourceCountry,
    sourceCountryCode: geo.sourceCountryCode || '',
    sourceCity: geo.sourceCity || 'Unknown',
    sourceRegion: geo.sourceRegion || 'Unknown',
    sourceIp: ipAddress,
    targetLat: target.lat,
    targetLng: target.lng,
    targetCountry: target.country,
    type: resolvedType,
    score: safeScore,
    classification: resolvedClassification,
    signals: resolvedSignals,
    sources: resolvedSourceStatus,
    intensity,
    color: COLOR_MAP[resolvedType] || '#9fb3c8',
    timestamp,
    provider: provider || 'fallback',
  };
}

const MAX_ATTACKS = 10;

function finalizeAttacks(attacks) {
  const seenIps = new Set();
  return attacks
    .filter((attack) => {
      const key = attack.sourceIp || `${attack.sourceLat}:${attack.sourceLng}`;
      if (seenIps.has(key)) return false;
      seenIps.add(key);
      return true;
    })
    .sort((a, b) => (b.score - a.score) || String(a.sourceIp).localeCompare(String(b.sourceIp)))
    .slice(0, MAX_ATTACKS);
}

module.exports = {
  SOURCE_STATUS_OK, SOURCE_STATUS_FAILED, SOURCE_STATUS_RATE_LIMITED, SOURCE_STATUS_UNAUTHORIZED,
  COLOR_MAP, THREAT_CLASSIFICATION, CLASSIFICATION_SCORE_BANDS,
  clampNumber, toNonNegativeNumber, classifyFromScore, mapClassificationToType,
  isSignalPresent, normalizeSourceStatus, calculateThreatScore, normalizeIntensity, normalizeThreatRecord, finalizeAttacks,
};
