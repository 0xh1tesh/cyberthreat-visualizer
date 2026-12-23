require('dotenv').config({ path: require('path').join(__dirname, '.env') });

const express = require('express');
const cors = require('cors');
const net = require('net');
const helmet = require('helmet');
const { rateLimit } = require('express-rate-limit');
const { AiBudgetError, createAiAccess } = require('./ai-access');
const { isPrivateOrBogon } = require('./ip-address');
const { fetchWithTimeout, isProviderTimeoutError } = require('./upstream-http');
const { createQuotaMonitor } = require('./provider-quotas');
const { createThreatProviders } = require('./threat-providers');
const { createThreatAggregator } = require('./threat-aggregation');
const { createThreatFeed } = require('./threat-feed');
const {
  COLOR_MAP, THREAT_CLASSIFICATION, CLASSIFICATION_SCORE_BANDS, clampNumber, toNonNegativeNumber,
  classifyFromScore, mapClassificationToType, normalizeIntensity, isSignalPresent, normalizeSourceStatus,
  calculateThreatScore, finalizeAttacks,
} = require('./threat-scoring');

const app = express();
const path = require('node:path');
const local = require.main === module && process.argv.includes('--local-gemini')
  ? require('./local-gemini') : null;
const PORT = local ? local.PORT : process.env.PORT || 5000;
const aiAccess = local
  ? local.createLocalGeminiAccess(path.join(__dirname, '.local-gemini.json'))
  : createAiAccess(process.env);

const PLACEHOLDER_KEY_PATTERN = /^your_[a-z0-9_]+_key_here$/i;

function readApiKey(envName) {
  const value = String(process.env[envName] || '').trim();
  if (!value) return '';
  if (PLACEHOLDER_KEY_PATTERN.test(value)) return '';
  return value;
}

const ABUSE_KEY = readApiKey('ABUSEIPDB_API_KEY');
const IPINFO_KEY = readApiKey('IPINFO_API_KEY');
const OTX_KEY = readApiKey('OTX_API_KEY');
const SHODAN_KEY = readApiKey('SHODAN_API_KEY');
const GEMINI_API_KEY = readApiKey('GEMINI_API_KEY');
const OPENAI_API_KEY = local ? '' : readApiKey('OPENAI_API_KEY');
const AI_PROVIDER = local ? 'gemini' : String(process.env.AI_PROVIDER || 'auto').trim().toLowerCase();

const hasGemini = !!GEMINI_API_KEY;
const hasOpenAI = !!OPENAI_API_KEY;

function getActiveProvider() {
  if (AI_PROVIDER === "gemini" && hasGemini) return "gemini";
  if (AI_PROVIDER === "openai" && hasOpenAI) return "openai";

  if (AI_PROVIDER === "auto") {
    if (hasGemini) return "gemini";
    if (hasOpenAI) return "openai";
  }

  return null;
}
const AI_MODEL = (process.env.AI_MODEL || 'gpt-4o-mini').trim();
const AI_TIMEOUT_MS = local ? 20000 : clampNumber(process.env.AI_CLASSIFIER_TIMEOUT_MS, 200, 800, 800);
const AI_REPORT_TIMEOUT_MS_RAW = Number(process.env.AI_REPORT_TIMEOUT_MS || 0);
const AI_REPORT_TIMEOUT_MS = local ? 30000 : Number.isFinite(AI_REPORT_TIMEOUT_MS_RAW) && AI_REPORT_TIMEOUT_MS_RAW > 0
  ? clampNumber(AI_REPORT_TIMEOUT_MS_RAW, 1000, 120000, 10000)
  : 10000;
const GEMINI_MODEL = local ? 'gemini-3.5-flash-lite' : (process.env.GEMINI_MODEL || 'gemini-flash-latest').trim();

const aiQuotas = createQuotaMonitor({});
let openaiAttempts = 0;

// These are application guardrails, independent of the account's plan.
const geminiRateLimit = local ? aiAccess.limits : {
  minuteRequests: [],
  dayRequests: [],
  MAX_RPM: Number(process.env.GEMINI_MAX_RPM) || 5,
  MAX_RPD: Number(process.env.GEMINI_MAX_RPD) || 20,
};

function isGeminiRateLimited() {
  const now = Date.now();
  geminiRateLimit.minuteRequests = geminiRateLimit.minuteRequests.filter((time) => now - time < 60 * 1000);
  geminiRateLimit.dayRequests = geminiRateLimit.dayRequests.filter((time) => now - time < 24 * 60 * 60 * 1000);
  return (
    geminiRateLimit.minuteRequests.length >= geminiRateLimit.MAX_RPM
    || geminiRateLimit.dayRequests.length >= geminiRateLimit.MAX_RPD
  );
}

function recordGeminiRequest() {
  const now = Date.now();
  geminiRateLimit.minuteRequests.push(now);
  geminiRateLimit.dayRequests.push(now);
}
const ACTIVE_AI_PROVIDER = getActiveProvider();
const ENABLE_AI_CLASSIFIER = ACTIVE_AI_PROVIDER !== null;
const AI_CONFIG_MODEL = ACTIVE_AI_PROVIDER === 'openai'
  ? AI_MODEL
  : ACTIVE_AI_PROVIDER === 'gemini'
    ? getGeminiModelName()
    : 'none';

// ── Startup Diagnostic ──────────────────────────────────────
console.log('\n[AI CONFIG]');
console.log(`Provider: ${ACTIVE_AI_PROVIDER || 'none'}`);
console.log(`Model: ${AI_CONFIG_MODEL}`);
console.log(`Gemini key present: ${hasGemini}`);
console.log(`AI enabled: ${ENABLE_AI_CLASSIFIER}`);
console.log('');
const AI_ENV_TOP_N = process.env.AI_TOP_N ?? process.env.AI_TOP_N_THREATS;
const AI_ENV_MIN_SCORE = process.env.AI_MIN_SCORE ?? process.env.AI_MIN_SCORE_FOR_CALL;
const AI_MIN_SCORE = clampNumber(AI_ENV_MIN_SCORE, 0, 100, 40);
const AI_AMBIGUOUS_SCORE_MIN = clampNumber(process.env.AI_AMBIGUOUS_SCORE_MIN, 30, 70, 35);
const AI_AMBIGUOUS_SCORE_MAX = clampNumber(process.env.AI_AMBIGUOUS_SCORE_MAX, 35, 85, 55);
const AI_TOP_N = Math.round(clampNumber(AI_ENV_TOP_N, 1, 10, 3));
const AI_THROTTLE_MS = clampNumber(process.env.AI_THROTTLE_MS, 100, 1500, 300);
const AI_CACHE_TTL_MS = clampNumber(process.env.AI_CACHE_TTL_MS, 5 * 60 * 1000, 10 * 60 * 1000, 10 * 60 * 1000);

const AI_PROVIDER_OPTIONS = ['openai', 'gemini', 'auto', 'off'];
const AI_REPORT_REASON_CODES = {
  NONE: 'none',
  NO_PROVIDER: 'no_provider',
  INVALID_MODEL: 'invalid_model',
  UPSTREAM_HTTP_ERROR: 'upstream_http_error',
  THROTTLED: 'throttled',
  TIMEOUT: 'timeout',
  NETWORK_ERROR: 'network_error',
  SCHEMA_MISMATCH: 'schema_mismatch',
  INTERNAL_ERROR: 'internal_error',
};


const AI_ERROR_CODES = {
  INVALID_MODEL: 'invalid_model',
  TIMEOUT: 'timeout',
  THROTTLED: 'throttled',
  UPSTREAM_HTTP_ERROR: 'upstream_http_error',
  NETWORK_ERROR: 'network_error',
  NO_PROVIDER: 'no_provider',
};

const AI_ERROR_LABELS = {
  [AI_ERROR_CODES.INVALID_MODEL]: 'Invalid model',
  [AI_ERROR_CODES.TIMEOUT]: 'AI timeout',
  [AI_ERROR_CODES.THROTTLED]: 'AI throttled',
  [AI_ERROR_CODES.UPSTREAM_HTTP_ERROR]: 'AI upstream error',
  [AI_ERROR_CODES.NETWORK_ERROR]: 'AI network error',
  [AI_ERROR_CODES.NO_PROVIDER]: 'No AI provider available',
  ai_budget_exhausted: 'The daily AI budget has been reached',
  ai_budget_unavailable: 'The AI budget is unavailable',
};

function buildAiError(code, detail = null, provider = null) {
  return {
    code,
    reason: AI_ERROR_LABELS[code] || 'AI error',
    detail: detail ? String(detail).trim() : null,
    provider,
  };
}


function normalizeAiProviderMode(value) {
  const normalized = String(value || '').trim().toLowerCase();
  return AI_PROVIDER_OPTIONS.includes(normalized) ? normalized : null;
}

function resolveAiProviderFromMode(mode) {
  if (mode === 'off') return null;
  if (mode === 'openai') return hasOpenAI ? 'openai' : null;
  if (mode === 'gemini') return hasGemini ? 'gemini' : null;
  if (mode === 'auto') {
    if (hasGemini) return 'gemini';
    if (hasOpenAI) return 'openai';
    return null;
  }
  return null;
}

function resolveDefaultAiProviderMode() {
  return normalizeAiProviderMode(AI_PROVIDER) || 'auto';
}

function resolveRequestAiSelection(req) {
  const headerMode = normalizeAiProviderMode(req?.get('X-AI-Provider'));
  const bodyMode = normalizeAiProviderMode(req?.body?.provider || req?.body?.aiProvider || req?.body?.mode);
  const queryMode = normalizeAiProviderMode(req?.query?.provider || req?.query?.aiProvider || req?.query?.mode);
  const requestedMode = headerMode || queryMode || bodyMode;
  const mode = requestedMode || resolveDefaultAiProviderMode();

  const thresholdCandidates = [req?.get('X-AI-Threshold'), req?.query?.threshold, req?.body?.threshold];
  let threshold = 70;
  for (const candidate of thresholdCandidates) {
    if (candidate === undefined || candidate === null || candidate === '') continue;
    const parsed = Number(candidate);
    if (Number.isFinite(parsed)) {
      threshold = Math.max(0, Math.min(100, parsed));
      break;
    }
  }

  return {
    mode,
    requestedMode,
    provider: resolveAiProviderFromMode(mode),
    threshold,
  };
}

function getAiProviderCacheKey(mode) {
  return resolveAiProviderFromMode(normalizeAiProviderMode(mode)) || 'off';
}


const CORS_ORIGINS = String(process.env.CORS_ORIGIN || 'http://localhost:5173,http://127.0.0.1:5173,http://localhost:4173')
  .split(',')
  .map((origin) => origin.trim())
  .filter(Boolean);

app.disable('x-powered-by');
app.use(helmet());
if (local) {
  app.use((req, res, next) => {
    if (!local.trusted(req)) return res.sendStatus(403);
    res.set('Content-Security-Policy', "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; frame-ancestors 'none'; object-src 'none'; base-uri 'none'");
    next();
  });
  app.use(express.static(path.join(__dirname, '../dist')));
} else {
  app.use(cors({ origin: CORS_ORIGINS }));
}
app.post(['/api/analyze', '/api/report'], aiAccess.requireAuthorization);
app.use(express.json({ limit: '16kb' }));

const aiRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: Number(process.env.AI_RATE_LIMIT_PER_MIN) || 10,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many AI requests. Please slow down.' },
});

// /api/threats is cheap when cached, but a miss fans out to every provider and the AI layer,
// and mode/threshold are client-controlled cache keys, so it needs its own (looser) budget.
const threatsRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  limit: Number(process.env.THREATS_RATE_LIMIT_PER_MIN) || 60,
  standardHeaders: 'draft-7',
  legacyHeaders: false,
  message: { error: 'Too many requests. Please slow down.' },
});


const aiCache = new Map();
let lastAiCallTime = 0;

const aiMetrics = {
  totalCalls: 0,
  successCalls: 0,
  failedCalls: 0,
  skippedLowScore: 0,
  skippedThrottle: 0,
  skippedCache: 0,
  cacheHits: 0,
  cacheMisses: 0,
};

function incrementAiMetric(metricKey, amount = 1) {
  if (!Object.prototype.hasOwnProperty.call(aiMetrics, metricKey)) return;
  const numericAmount = Number(amount);
  if (!Number.isFinite(numericAmount)) return;
  aiMetrics[metricKey] += numericAmount;
}

function snapshotAiMetrics() {
  return {
    totalCalls: aiMetrics.totalCalls,
    successCalls: aiMetrics.successCalls,
    failedCalls: aiMetrics.failedCalls,
    skippedLowScore: aiMetrics.skippedLowScore,
    skippedThrottle: aiMetrics.skippedThrottle,
    skippedCache: aiMetrics.skippedCache,
    cacheHits: aiMetrics.cacheHits,
    cacheMisses: aiMetrics.cacheMisses,
  };
}


function scrubSecrets(text) {
  let out = String(text || '');
  for (const secret of [ABUSE_KEY, IPINFO_KEY, OTX_KEY, SHODAN_KEY, GEMINI_API_KEY, OPENAI_API_KEY, process.env.AI_ACCESS_TOKEN, process.env.UPSTASH_REDIS_REST_TOKEN]) {
    if (secret) out = out.split(secret).join('[redacted]');
  }
  return out.replace(/([?&](?:key|token)=)[^&\s]+/gi, '$1[redacted]');
}


async function fetchPaidAi(operation, provider, url, options, timeoutMs) {
  await aiAccess.reserve(operation, provider);
  if (!local && provider === 'gemini') {
    if (isGeminiRateLimited()) throw new AiBudgetError(AI_ERROR_CODES.THROTTLED);
    recordGeminiRequest();
  }
  if (provider === 'openai') openaiAttempts++;
  const response = await fetchWithTimeout(url, { ...options, redirect: 'error' }, timeoutMs);
  if (provider === 'openai') aiQuotas.observe(provider, response.headers);
  return response;
}

function aiBudgetStatus(code) {
  if (code === 'ai_budget_exhausted') return 429;
  if (code === 'ai_budget_unavailable') return 503;
  return null;
}


function normalizeAiClassification(value) {
  const text = String(value || '').trim().toUpperCase();
  if (!text) return null;
  if (text === THREAT_CLASSIFICATION.DDOS || text === 'DDoS'.toUpperCase()) return THREAT_CLASSIFICATION.DDOS;
  if (text === THREAT_CLASSIFICATION.MALWARE) return THREAT_CLASSIFICATION.MALWARE;
  if (text === THREAT_CLASSIFICATION.SCAN) return THREAT_CLASSIFICATION.SCAN;
  if (text === THREAT_CLASSIFICATION.LOW) return THREAT_CLASSIFICATION.LOW;
  return null;
}

function parseAiJson(content) {
  if (!content || typeof content !== 'string') return null;

  try {
    return JSON.parse(content);
  } catch {
    const firstBrace = content.indexOf('{');
    const lastBrace = content.lastIndexOf('}');
    if (firstBrace === -1 || lastBrace === -1 || lastBrace <= firstBrace) return null;
    const candidate = content.slice(firstBrace, lastBrace + 1);
    try {
      return JSON.parse(candidate);
    } catch {
      return null;
    }
  }
}

function safeErrorDetail(err) {
  if (isProviderTimeoutError(err)) return 'timeout';
  const code = err?.cause?.code || err?.code;
  if (code && /^[A-Z_]{3,32}$/.test(String(code))) return String(code);
  return 'request_failed';
}

function truncateForLog(value, maxLength = 180) {
  const text = scrubSecrets(value).replace(/\s+/g, ' ').trim();
  if (!text) return '';
  if (text.length <= maxLength) return text;
  return `${text.slice(0, maxLength)}...`;
}

async function readResponseTextSafe(response) {
  try {
    return await response.text();
  } catch {
    return '';
  }
}

function normalizeSignalHashValue(value) {
  if (!isSignalPresent(value)) return 'null';
  const numeric = Number(value);
  if (!Number.isFinite(numeric)) return 'null';
  return numeric.toFixed(2);
}

function buildSignalHash(signals = {}) {
  return [
    normalizeSignalHashValue(signals.abuseScore),
    normalizeSignalHashValue(signals.otxHits),
    normalizeSignalHashValue(signals.portExposure),
  ].join('|');
}

// The kind carries the resolved provider so a verdict cached for one model is never served for another.
function aiCacheKind(kind, mode) {
  return `${kind}:${getAiProviderCacheKey(mode)}`;
}

function buildAiCacheKey(kind, payload = {}) {
  const ip = String(payload.sourceIp || payload.ip || 'unknown').trim() || 'unknown';
  const signalShape = {
    abuseScore: payload?.signals?.abuseScore ?? payload.abuseConfidenceScore ?? null,
    otxHits: payload?.signals?.otxHits ?? payload.otxHits ?? null,
    portExposure: payload?.signals?.portExposure ?? payload.openPorts ?? payload.portExposure ?? null,
  };
  return `${String(kind || 'generic')}|${ip}|${buildSignalHash(signalShape)}`;
}

const AI_CACHE_MAX_ENTRIES = 1000;
const AI_FAILURE_CACHE_TTL_MS = 30 * 1000;

function pruneAiCache(now = Date.now()) {
  for (const [key, entry] of aiCache.entries()) {
    if (!entry || !Number.isFinite(entry.expiresAt) || entry.expiresAt <= now) {
      aiCache.delete(key);
    }
  }
}

setInterval(() => pruneAiCache(Date.now()), 60 * 1000).unref();

function readAiCache(cacheKey) {
  const entry = aiCache.get(cacheKey);
  if (!entry) return null;
  if (!Number.isFinite(entry.expiresAt) || entry.expiresAt <= Date.now()) {
    aiCache.delete(cacheKey);
    return null;
  }
  // Re-insert so Map iteration order tracks recency (LRU).
  aiCache.delete(cacheKey);
  aiCache.set(cacheKey, entry);
  return entry.value;
}

function writeAiCache(cacheKey, value, ttlMs = AI_CACHE_TTL_MS) {
  aiCache.delete(cacheKey);
  aiCache.set(cacheKey, { value, expiresAt: Date.now() + ttlMs });
  while (aiCache.size > AI_CACHE_MAX_ENTRIES) {
    aiCache.delete(aiCache.keys().next().value);
  }
}

function isScanMalwareAmbiguous(score, classification) {
  const safeScore = clampNumber(score, 0, 100, 0);
  const normalizedClassification = String(classification || '').toUpperCase();
  if (normalizedClassification !== THREAT_CLASSIFICATION.SCAN && normalizedClassification !== THREAT_CLASSIFICATION.MALWARE) {
    return false;
  }
  return safeScore >= AI_AMBIGUOUS_SCORE_MIN && safeScore <= AI_AMBIGUOUS_SCORE_MAX;
}

function shouldAttemptAiForThreat(ruleThreat, explicitRequest = false) {
  if (explicitRequest) {
    return { shouldCall: true, reason: 'explicit request' };
  }

  const score = clampNumber(ruleThreat?.score, 0, 100, 0);
  const classification = String(ruleThreat?.classification || '').toUpperCase();

  if (score >= AI_MIN_SCORE) {
    return { shouldCall: true, reason: `score >= ${AI_MIN_SCORE}` };
  }

  if (isScanMalwareAmbiguous(score, classification)) {
    return { shouldCall: true, reason: 'ambiguous SCAN/MALWARE boundary' };
  }

  return { shouldCall: false, reason: 'low score' };
}

function isAiThrottled(now = Date.now()) {
  return (now - lastAiCallTime) < AI_THROTTLE_MS;
}

function markAiCallStart(now = Date.now()) {
  lastAiCallTime = now;
}

function resolveAiAttemptProviders(mode) {
  if (mode === 'off') return [];
  if (mode === 'openai') return hasOpenAI ? ['openai'] : [];
  if (mode === 'gemini') return hasGemini ? ['gemini'] : [];
  if (mode === 'auto') {
    const providers = [];
    if (hasGemini) providers.push('gemini');
    if (hasOpenAI) providers.push('openai');
    return providers;
  }
  return [];
}

async function classifyThreatWithAI(normalizedThreat, mode) {
  if (!normalizedThreat || typeof normalizedThreat !== 'object') {
    return {
      result: null,
      providerUsed: 'none',
      fallback: false,
      attemptedProviders: [],
    };
  }

  const attemptedProviders = resolveAiAttemptProviders(mode);
  if (attemptedProviders.length === 0) {
    return {
      result: null,
      providerUsed: 'none',
      fallback: false,
      attemptedProviders,
    };
  }

  const requestPayload = {
    sourceCountry: sanitizeCountryInput(normalizedThreat.sourceCountry),
    provider: normalizedThreat.provider,
    sourceIp: local ? undefined : normalizedThreat.sourceIp,
    score: normalizedThreat.score,
    intensity: normalizedThreat.intensity,
    signals: normalizedThreat.signals,
  };

  let lastError = null;
  for (let i = 0; i < attemptedProviders.length; i += 1) {
    const provider = attemptedProviders[i];
    let outcome;
    try {
      outcome = provider === 'openai'
        ? await classifyWithOpenAI(requestPayload)
        : await classifyWithGemini(requestPayload);
    } catch (err) {
      if (!(err instanceof AiBudgetError)) throw err;
      lastError = buildAiError(err.code, null, provider);
      break;
    }

    if (outcome?.result) {
      return {
        result: outcome.result,
        providerUsed: provider,
        fallback: i > 0,
        attemptedProviders,
        error: null,
      };
    }

    if (outcome?.error) {
      lastError = outcome.error;
    }
  }

  return {
    result: null,
    providerUsed: 'none',
    fallback: attemptedProviders.length > 1,
    attemptedProviders,
    error: lastError,
  };
}

function normalizeAiResponse(parsed) {
  const type = normalizeAiClassification(parsed?.type);
  if (!type) return null;
  return {
    type,
    confidence: clampNumber(parsed?.confidence, 0, 100, 0),
    reason: String(parsed?.reasoning || parsed?.reason || '').trim().slice(0, 280),
    reasoning: String(parsed?.reasoning || parsed?.reason || '').trim().slice(0, 280),
  };
}

async function classifyWithOpenAI(data) {
  if (!OPENAI_API_KEY) {
    return { result: null, error: buildAiError(AI_ERROR_CODES.NO_PROVIDER, 'OPENAI_API_KEY missing', 'openai') };
  }

  const body = {
    model: AI_MODEL,
    temperature: 0,
    max_tokens: 140,
    messages: [
      {
        role: 'system',
        content: 'You classify cyber threats. Return strict JSON object only with keys: type, confidence, reason. type must be one of DDOS, MALWARE, SCAN, LOW. confidence must be number 0-100. Keep reason short.',
      },
      {
        role: 'user',
        content: JSON.stringify(data),
      },
    ],
    response_format: { type: 'json_object' },
  };

  try {
    const response = await fetchPaidAi('classify', 'openai',
      'https://api.openai.com/v1/chat/completions',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${OPENAI_API_KEY}`,
        },
        body: JSON.stringify(body),
      },
      AI_TIMEOUT_MS
    );
    if (!response.ok) {
      if (response.status === 429) {
        return { result: null, error: buildAiError(AI_ERROR_CODES.THROTTLED, 'openai_rate_limited', 'openai') };
      }
      return { result: null, error: buildAiError(AI_ERROR_CODES.UPSTREAM_HTTP_ERROR, `openai_http_${response.status}`, 'openai') };
    }

    const json = await response.json();
    const content = json?.choices?.[0]?.message?.content;
    const parsed = parseAiJson(content);
    return { result: normalizeAiResponse(parsed), error: null };
  } catch (err) {
    if (err instanceof AiBudgetError) throw err;
    return {
      result: null,
      error: buildAiError(
        isAiTimeoutError(err) ? AI_ERROR_CODES.TIMEOUT : AI_ERROR_CODES.NETWORK_ERROR,
        safeErrorDetail(err),
        'openai'
      ),
    };
  }
}

async function classifyWithGemini(data) {
  if (!GEMINI_API_KEY) {
    console.warn('[Gemini Classify] No GEMINI_API_KEY — skipping');
    return { result: null, error: buildAiError(AI_ERROR_CODES.NO_PROVIDER, 'GEMINI_API_KEY missing', 'gemini') };
  }

  const PROMPT_STRING = `You classify cyber threats. Return strict JSON object only with keys: type, confidence, reason. type must be one of DDOS, MALWARE, SCAN, LOW. confidence must be number 0-100. Keep reason short.\n\n${JSON.stringify(data)}`;

  const body = {
    generationConfig: { maxOutputTokens: 1024, responseMimeType: 'application/json' },
    contents: [
      {
        parts: [{ text: PROMPT_STRING }]
      }
    ]
  };

  const model = getGeminiModelName();
  const endpoint = `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`;
  if (isGeminiRateLimited()) {
    console.warn('[Gemini Classify] Local rate-limit guard: RPM or RPD limit reached, skipping call');
    return { result: null, error: buildAiError(AI_ERROR_CODES.THROTTLED, 'gemini_local_rate_limit', 'gemini') };
  }
  try {
    const response = await fetchPaidAi('classify', 'gemini',
      endpoint,
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'x-goog-api-key': GEMINI_API_KEY,
        },
        body: JSON.stringify(body),
      },
      AI_TIMEOUT_MS
    );

    console.log(`[Gemini Classify] HTTP ${response.status}`);

    if (!response.ok) {
      const errorText = await readResponseTextSafe(response);
      if (response.status === 404) {
        console.warn(`[Gemini Classify] Invalid model (HTTP 404): ${model}`);
        return { result: null, error: buildAiError(AI_ERROR_CODES.INVALID_MODEL, `gemini_http_404_${model}`, 'gemini') };
      }
      if (response.status === 429) {
        console.warn('[Gemini Classify] Rate limit hit (429)');
        return { result: null, error: buildAiError(AI_ERROR_CODES.THROTTLED, 'gemini_rate_limited', 'gemini') };
      }
      console.warn(`[Gemini Classify] API Error: HTTP ${response.status}: ${truncateForLog(errorText, 200)}`);
      return { result: null, error: buildAiError(AI_ERROR_CODES.UPSTREAM_HTTP_ERROR, `gemini_http_${response.status}`, 'gemini') };
    }

    const json = await response.json();
    if (!json.candidates || !json.candidates[0]?.content?.parts?.length) {
      console.warn('[Gemini Classify] No candidates in response');
      return { result: null, error: buildAiError(AI_ERROR_CODES.UPSTREAM_HTTP_ERROR, 'gemini_no_candidates', 'gemini') };
    }

    const text = json.candidates[0].content.parts[0].text;
    if (typeof text !== 'string' || !text.trim()) {
      console.warn('[Gemini Classify] Candidate has no text part');
      return { result: null, error: buildAiError(AI_ERROR_CODES.UPSTREAM_HTTP_ERROR, 'gemini_no_text', 'gemini') };
    }
    let parsed;
    try {
      parsed = JSON.parse(text.replace(/```json/gi, '').replace(/```/g, '').trim());
    } catch {
      console.warn('[Gemini Classify] JSON parse failed, attempting brace extraction');
      parsed = parseAiJson(text);
      if (!parsed) {
        console.warn('[Gemini Classify] All parse attempts failed');
        return { result: null, error: buildAiError(AI_ERROR_CODES.UPSTREAM_HTTP_ERROR, 'gemini_parse_failed', 'gemini') };
      }
    }

    const normalized = normalizeAiResponse(parsed);
    if (normalized) {
      console.log(`[Gemini Classify] Result: type=${normalized.type} confidence=${normalized.confidence}`);
    } else {
      console.warn('[Gemini Classify] normalizeAiResponse returned null');
    }
    return { result: normalized, error: null };
  } catch (err) {
    if (err instanceof AiBudgetError) throw err;
    console.warn(`[Gemini Classify] Fetch error: ${err.message}`);
    return {
      result: null,
      error: buildAiError(
        isAiTimeoutError(err) ? AI_ERROR_CODES.TIMEOUT : AI_ERROR_CODES.NETWORK_ERROR,
        safeErrorDetail(err),
        'gemini'
      ),
    };
  }
}

const AI_REPORT_SYSTEM_PROMPT = `You are a cybersecurity incident report generator.

You will receive a JSON object describing a network threat.

Respond ONLY with valid JSON in this exact format (no markdown, no extra text):

{
  "executive_summary": "2-3 sentences explaining the threat clearly",
  "technical_analysis": "brief explanation of signals and reasoning",
  "risk_level": "LOW | MEDIUM | HIGH | CRITICAL",
  "recommended_action": "specific mitigation steps"
}

Base your reasoning on:
- abuseConfidenceScore
- otxHits
- openPorts
- classification
- score

Keep it concise, professional, and deterministic.`;

const AI_REPORT_RISK_LEVELS = new Set(['LOW', 'MEDIUM', 'HIGH', 'CRITICAL']);

function toRiskLevelFromScore(score) {
  const safeScore = clampNumber(score, 0, 100, NaN);
  if (!Number.isFinite(safeScore)) return null;
  if (safeScore >= 85) return 'CRITICAL';
  if (safeScore >= 65) return 'HIGH';
  if (safeScore >= 35) return 'MEDIUM';
  return 'LOW';
}

function normalizeAiReportRiskLevel(value) {
  const text = String(value || '').trim().toUpperCase();
  if (!text) return null;
  if (text.includes('CRIT')) return 'CRITICAL';
  if (text.includes('HIGH')) return 'HIGH';
  if (text.includes('MED')) return 'MEDIUM';
  if (text.includes('LOW')) return 'LOW';
  return null;
}

function buildAiReportSummaryFallbacks(payload) {
  const sourceCountry = String(payload?.sourceCountry || 'Unknown source');
  const classification = String(payload?.classification || 'LOW').toUpperCase();
  const score = Number.isFinite(payload?.score) ? Number(payload.score).toFixed(1) : '0.0';
  const abuseScore = Number.isFinite(payload?.abuseConfidenceScore) ? Number(payload.abuseConfidenceScore).toFixed(0) : '0';
  const otxHits = Number.isFinite(payload?.otxHits) ? Number(payload.otxHits).toFixed(0) : '0';
  const openPorts = Number.isFinite(payload?.openPorts) ? Number(payload.openPorts).toFixed(0) : '0';

  return {
    executive_summary: `Potential ${classification} activity detected from ${sourceCountry} (score ${score}).`,
    technical_analysis: `Signal snapshot: abuseScore=${abuseScore}, otxHits=${otxHits}, openPorts=${openPorts}. Review report indicators for analyst confirmation.`,
    recommended_action: 'Block or rate-limit suspicious sources, monitor related indicators, and audit exposed services for immediate hardening.',
  };
}

function normalizeAiReportSummary(parsed, payload) {
  if (!parsed || typeof parsed !== 'object') return null;

  const fallback = buildAiReportSummaryFallbacks(payload);

  const executiveSummary = String(parsed.executive_summary || parsed.executiveSummary || '').trim();
  const technicalAnalysis = String(parsed.technical_analysis || parsed.technicalAnalysis || '').trim();
  const recommendedAction = String(parsed.recommended_action || parsed.recommendedAction || '').trim();

  const explicitRisk = normalizeAiReportRiskLevel(
    parsed.risk_level || parsed.riskLevel || parsed.risk || parsed.level
  );
  const scoreRisk = toRiskLevelFromScore(parsed.score ?? parsed.threat_score ?? parsed.threatScore ?? payload?.score);
  const riskLevel = explicitRisk || scoreRisk;

  const hasNarrative = Boolean(executiveSummary || technicalAnalysis || recommendedAction);
  if (!hasNarrative || !riskLevel) {
    return null;
  }

  if (!AI_REPORT_RISK_LEVELS.has(riskLevel)) {
    return null;
  }

  return {
    executive_summary: executiveSummary || technicalAnalysis || fallback.executive_summary,
    technical_analysis: technicalAnalysis || fallback.technical_analysis,
    risk_level: riskLevel,
    recommended_action: recommendedAction || fallback.recommended_action,
  };
}

function normalizeAiReportSummaryFromContent(content, payload) {
  const parsed = parseAiJson(content);
  const normalized = normalizeAiReportSummary(parsed, payload);
  if (normalized) {
    return normalized;
  }

  const plainText = String(content || '').replace(/\s+/g, ' ').trim();
  if (plainText.length < 24) {
    return null;
  }

  const extractJsonLikeField = (key) => {
    const pattern = new RegExp(`"${key}"\\s*:\\s*"([^\\"]+)`, 'i');
    const match = plainText.match(pattern);
    return match ? String(match[1]).trim() : '';
  };

  const extractedExecutive = extractJsonLikeField('executive_summary');
  const extractedTechnical = extractJsonLikeField('technical_analysis');
  const extractedAction = extractJsonLikeField('recommended_action');
  const extractedRisk = normalizeAiReportRiskLevel(extractJsonLikeField('risk_level'));

  const fallback = buildAiReportSummaryFallbacks(payload);
  const inferredRisk = extractedRisk
    || normalizeAiReportRiskLevel(plainText)
    || toRiskLevelFromScore(payload?.score)
    || 'MEDIUM';

  const hasExtractedFields = Boolean(extractedExecutive || extractedTechnical || extractedAction);
  if (hasExtractedFields) {
    return {
      executive_summary: extractedExecutive || extractedTechnical || fallback.executive_summary,
      technical_analysis: extractedTechnical || fallback.technical_analysis,
      risk_level: AI_REPORT_RISK_LEVELS.has(inferredRisk) ? inferredRisk : 'MEDIUM',
      recommended_action: extractedAction || fallback.recommended_action,
    };
  }

  const cleanedPlain = plainText
    .replace(/^\{+\s*/, '')
    .replace(/\s*\}+$/, '')
    .trim();

  return {
    executive_summary: cleanedPlain.length > 320 ? `${cleanedPlain.slice(0, 317)}...` : cleanedPlain,
    technical_analysis: fallback.technical_analysis,
    risk_level: AI_REPORT_RISK_LEVELS.has(inferredRisk) ? inferredRisk : 'MEDIUM',
    recommended_action: fallback.recommended_action,
  };
}

function buildAiReportAttemptResult({
  summary = null,
  reasonCode = AI_REPORT_REASON_CODES.INTERNAL_ERROR,
  reasonDetail = null,
  provider = null,
} = {}) {
  return {
    summary,
    reasonCode,
    reasonDetail: reasonDetail ? String(reasonDetail).trim() : null,
    provider,
  };
}

function isAiTimeoutError(err) {
  // fetchWithTimeout aborts with "This operation was aborted", so the error name matters, not just the text.
  if (isProviderTimeoutError(err)) return true;
  return String(err?.message || '').toLowerCase().includes('timeout');
}

function sanitizeIpInput(value) {
  const text = String(value || '').trim();
  return net.isIP(text) ? text : '';
}

function sanitizeCountryInput(value) {
  return String(value || '')
    .replace(/[^\p{L}\p{M}\s.,'()-]/gu, '')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 64);
}

function sanitizeClassificationInput(value) {
  const text = String(value || '').trim().toUpperCase();
  return Object.values(THREAT_CLASSIFICATION).includes(text) ? text : 'LOW';
}

function sanitizeCount(value, max = 1000000) {
  const numeric = Number(value);
  if (!Number.isFinite(numeric) || numeric < 0) return 0;
  return Math.min(numeric, max);
}

function buildReportThreatPayload(threat) {
  const abuseConfidenceScore = clampNumber(threat?.signals?.abuseScore, 0, 100, 0);
  const otxHits = sanitizeCount(threat?.signals?.otxHits);
  const openPorts = sanitizeCount(threat?.signals?.portExposure);

  return {
    ip: sanitizeIpInput(threat?.sourceIp || threat?.ip),
    sourceCountry: sanitizeCountryInput(threat?.sourceCountry),
    abuseConfidenceScore,
    otxHits,
    openPorts,
    classification: sanitizeClassificationInput(threat?.classification),
    score: clampNumber(threat?.score, 0, 100, 0),
  };
}

function getGeminiModelName() {
  const configured = String(process.env.GEMINI_MODEL || '').trim();
  if (!local && configured) return configured;
  return GEMINI_MODEL;
}

function buildGeminiReportRequestBodies(payload) {
  if (local) payload = { ...payload, ip: undefined };
  const PROMPT_STRING = `${AI_REPORT_SYSTEM_PROMPT}\n\n${JSON.stringify(payload)}`;
  return [
    {
      generationConfig: { maxOutputTokens: 2048, responseMimeType: 'application/json' },
      contents: [
        {
          role: 'user',
          parts: [{ text: PROMPT_STRING }],
        },
      ],
    }
  ];
}

async function generateReportSummaryWithOpenAI(payload) {
  if (!OPENAI_API_KEY) {
    return buildAiReportAttemptResult({
      reasonCode: AI_REPORT_REASON_CODES.NO_PROVIDER,
      reasonDetail: 'OPENAI_API_KEY is missing',
      provider: 'openai',
    });
  }

  const body = {
    model: AI_MODEL,
    temperature: 0,
    max_tokens: 280,
    messages: [
      {
        role: 'system',
        content: AI_REPORT_SYSTEM_PROMPT,
      },
      {
        role: 'user',
        content: JSON.stringify(payload),
      },
    ],
    response_format: { type: 'json_object' },
  };

  try {
    const response = await fetchPaidAi('report', 'openai',
      'https://api.openai.com/v1/chat/completions',
      {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${OPENAI_API_KEY}`,
        },
        body: JSON.stringify(body),
      },
      AI_REPORT_TIMEOUT_MS
    );

    if (!response.ok) {
      const errorText = await readResponseTextSafe(response);
      console.warn(`[AI Report][openai] HTTP ${response.status}: ${truncateForLog(errorText)}`);
      return buildAiReportAttemptResult({
        reasonCode: AI_REPORT_REASON_CODES.UPSTREAM_HTTP_ERROR,
        reasonDetail: `openai_http_${response.status}`,
        provider: 'openai',
      });
    }

    const json = await response.json();
    const content = json?.choices?.[0]?.message?.content;
    const normalized = normalizeAiReportSummaryFromContent(content, payload);
    if (!normalized) {
      console.warn('[AI Report][openai] Response did not match expected JSON schema');
      return buildAiReportAttemptResult({
        reasonCode: AI_REPORT_REASON_CODES.SCHEMA_MISMATCH,
        reasonDetail: 'openai_schema_mismatch',
        provider: 'openai',
      });
    }
    return buildAiReportAttemptResult({
      summary: normalized,
      reasonCode: AI_REPORT_REASON_CODES.NONE,
      provider: 'openai',
    });
  } catch (err) {
    if (err instanceof AiBudgetError) throw err;
    console.warn('[AI Report][openai] Request failed:', err.message);
    return buildAiReportAttemptResult({
      reasonCode: isAiTimeoutError(err)
        ? AI_REPORT_REASON_CODES.TIMEOUT
        : AI_REPORT_REASON_CODES.NETWORK_ERROR,
      reasonDetail: safeErrorDetail(err),
      provider: 'openai',
    });
  }
}

async function generateReportSummaryWithGemini(payload) {
  if (!GEMINI_API_KEY) {
    return buildAiReportAttemptResult({
      reasonCode: AI_REPORT_REASON_CODES.NO_PROVIDER,
      reasonDetail: 'GEMINI_API_KEY is missing',
      provider: 'gemini',
    });
  }

  const requestBodies = buildGeminiReportRequestBodies(payload);
  const model = getGeminiModelName();

  try {
    let lastFailure = buildAiReportAttemptResult({
      reasonCode: AI_REPORT_REASON_CODES.INTERNAL_ERROR,
      reasonDetail: 'gemini_unknown',
      provider: 'gemini',
    });

    for (let bodyIndex = 0; bodyIndex < requestBodies.length; bodyIndex += 1) {
      if (isGeminiRateLimited()) {
        return buildAiReportAttemptResult({
          reasonCode: AI_REPORT_REASON_CODES.THROTTLED,
          reasonDetail: 'gemini_local_rate_limit',
          provider: 'gemini',
        });
      }
      const response = await fetchPaidAi('report', 'gemini',
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent`,
        {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json',
            'x-goog-api-key': GEMINI_API_KEY,
          },
          body: JSON.stringify(requestBodies[bodyIndex]),
        },
        AI_REPORT_TIMEOUT_MS
      );

      if (!response.ok) {
        const errorText = await readResponseTextSafe(response);
        console.warn(`[AI Report][gemini:${model}:fmt${bodyIndex}] HTTP ${response.status}: ${truncateForLog(errorText)}`);

        if (response.status === 404) {
          return buildAiReportAttemptResult({
            reasonCode: AI_REPORT_REASON_CODES.INVALID_MODEL,
            reasonDetail: `gemini_http_404_${model}_fmt${bodyIndex}`,
            provider: 'gemini',
          });
        }

        if (response.status === 401 || response.status === 403 || response.status === 429) {
          return buildAiReportAttemptResult({
            reasonCode: AI_REPORT_REASON_CODES.UPSTREAM_HTTP_ERROR,
            reasonDetail: `gemini_http_${response.status}_${model}_fmt${bodyIndex}`,
            provider: 'gemini',
          });
        }

        lastFailure = buildAiReportAttemptResult({
          reasonCode: AI_REPORT_REASON_CODES.UPSTREAM_HTTP_ERROR,
          reasonDetail: `gemini_http_${response.status}_${model}_fmt${bodyIndex}`,
          provider: 'gemini',
        });
        continue;
      }

      const json = await response.json();
      const text = json?.candidates?.[0]?.content?.parts?.[0]?.text;
      if (!text) continue;
      const normalized = normalizeAiReportSummaryFromContent(text, payload);
      if (normalized) {
        return buildAiReportAttemptResult({
          summary: normalized,
          reasonCode: AI_REPORT_REASON_CODES.NONE,
          provider: 'gemini',
        });
      }

      console.warn(`[AI Report][gemini:${model}:fmt${bodyIndex}] Response did not match expected JSON schema`);
      lastFailure = buildAiReportAttemptResult({
        reasonCode: AI_REPORT_REASON_CODES.SCHEMA_MISMATCH,
        reasonDetail: `gemini_schema_mismatch_${model}_fmt${bodyIndex}`,
        provider: 'gemini',
      });
    }

    return lastFailure;
  } catch (err) {
    if (err instanceof AiBudgetError) throw err;
    console.warn('[AI Report][gemini] Request failed:', err.message);
    return buildAiReportAttemptResult({
      reasonCode: isAiTimeoutError(err)
        ? AI_REPORT_REASON_CODES.TIMEOUT
        : AI_REPORT_REASON_CODES.NETWORK_ERROR,
      reasonDetail: safeErrorDetail(err),
      provider: 'gemini',
    });
  }
}

async function generateAiReportSummary(threat, mode = resolveDefaultAiProviderMode(), options = {}) {
  const explicitRequest = options?.explicitRequest !== false;

  if (!threat || typeof threat !== 'object') {
    return {
      ...buildAiReportAttemptResult({
        reasonCode: AI_REPORT_REASON_CODES.INTERNAL_ERROR,
        reasonDetail: 'invalid_threat_payload',
      }),
      attemptedProviders: [],
    };
  }

  const attemptedProviders = resolveAiAttemptProviders(mode);
  if (attemptedProviders.length === 0) {
    console.warn(`[AI Report] No providers available for mode=${mode}`);
    return {
      ...buildAiReportAttemptResult({
        reasonCode: AI_REPORT_REASON_CODES.NO_PROVIDER,
        reasonDetail: `mode=${mode}`,
      }),
      attemptedProviders,
    };
  }

  const payload = buildReportThreatPayload(threat);
  const reportCacheKey = buildAiCacheKey(aiCacheKind('report', mode), {
    sourceIp: payload.ip,
    abuseConfidenceScore: payload.abuseConfidenceScore,
    otxHits: payload.otxHits,
    openPorts: payload.openPorts,
  });

  const cachedReport = readAiCache(reportCacheKey);
  if (cachedReport) {
    incrementAiMetric('cacheHits');
    incrementAiMetric('skippedCache');
    
    return cachedReport;
  }
  incrementAiMetric('cacheMisses');

  const now = Date.now();
  if (!explicitRequest && isAiThrottled(now)) {
    incrementAiMetric('skippedThrottle');
    
    const throttledResult = {
      ...buildAiReportAttemptResult({
        reasonCode: AI_REPORT_REASON_CODES.THROTTLED,
        reasonDetail: `ai_throttle_${AI_THROTTLE_MS}ms`,
        provider: null,
      }),
      attemptedProviders,
    };
    writeAiCache(reportCacheKey, throttledResult, AI_FAILURE_CACHE_TTL_MS);
    return throttledResult;
  }

  incrementAiMetric('totalCalls');
  markAiCallStart(now);

  let lastFailure = buildAiReportAttemptResult({
    reasonCode: AI_REPORT_REASON_CODES.INTERNAL_ERROR,
    reasonDetail: `mode=${mode}`,
  });

  try {
    for (let i = 0; i < attemptedProviders.length; i += 1) {
      const provider = attemptedProviders[i];
      const attempt = provider === 'openai'
        ? await generateReportSummaryWithOpenAI(payload)
        : await generateReportSummaryWithGemini(payload);

      if (attempt.summary) {
        incrementAiMetric('successCalls');
        const successResult = {
          ...attempt,
          attemptedProviders,
        };
        writeAiCache(reportCacheKey, successResult);
        return successResult;
      }

      lastFailure = attempt;
    }
  } catch (err) {
    incrementAiMetric('failedCalls');
    if (err instanceof AiBudgetError) {
      return { ...buildAiReportAttemptResult({ reasonCode: err.code }), attemptedProviders };
    }
    console.warn('[AI Report] Summary generation failed:', err.message);
    const failureResult = {
      ...buildAiReportAttemptResult({
        reasonCode: AI_REPORT_REASON_CODES.INTERNAL_ERROR,
        reasonDetail: safeErrorDetail(err),
      }),
      attemptedProviders,
    };
    writeAiCache(reportCacheKey, failureResult, AI_FAILURE_CACHE_TTL_MS);
    return failureResult;
  }

  console.warn(`[AI Report] No summary generated (mode=${mode}, attempted=${attemptedProviders.join(',')})`);
  incrementAiMetric('failedCalls');

  const finalFailure = {
    ...lastFailure,
    attemptedProviders,
  };
  writeAiCache(reportCacheKey, finalFailure, AI_FAILURE_CACHE_TTL_MS);
  return finalFailure;
}

function emptyAiSummary(reasonCode = AI_REPORT_REASON_CODES.NONE, reasonDetail = null, attemptedProviders = []) {
  return {
    used: false,
    executive_summary: null,
    technical_analysis: null,
    risk_level: null,
    recommended_action: null,
    reason_code: reasonCode,
    reason_detail: reasonDetail ? String(reasonDetail) : null,
    attempted_providers: Array.isArray(attemptedProviders) ? attemptedProviders.map(String) : [],
  };
}

async function applyOptionalAiLayer(ruleThreat, mode, threshold = 70, options = {}) {
  if (!ruleThreat) return null;

  const {
    eligibleForTopN = true,
    explicitRequest = false,
  } = options;

  const ruleScore = clampNumber(ruleThreat.score, 0, 100, 0);
  const attemptedProviders = resolveAiAttemptProviders(mode);
  const aiEnabled = attemptedProviders.length > 0;

  const buildFallback = (
    reasonText,
    {
      isFiltered = false,
      enabled = aiEnabled,
      fallback = true,
      provider = null,
      confidence = null,
      reasonCode = null,
    } = {}
  ) => ({
    ...ruleThreat,
    ai: {
      used: false,
      provider,
      confidence,
      reasoning: null,
      enabled,
      fallback,
      reason: reasonText,
      reasonCode,
      filtered: isFiltered,
    },
    signals: {
      ...(ruleThreat.signals || {}),
      ruleScore,
    },
  });

  const buildAppliedResult = (aiOutcome, aiResult) => {
    // The model's verdict decides the class; confidence only gates whether it is applied.
    // The evidence-based rule score is kept, clamped into the verdict's band so score and class agree.
    const finalClassification = aiResult.type;
    const band = CLASSIFICATION_SCORE_BANDS[finalClassification] || CLASSIFICATION_SCORE_BANDS[THREAT_CLASSIFICATION.LOW];
    const finalScore = clampNumber(ruleScore, band.min, band.max, ruleScore);
    const finalType = mapClassificationToType(finalClassification);

    return {
      ...ruleThreat,
      score: finalScore,
      classification: finalClassification,
      type: finalType,
      intensity: normalizeIntensity(finalScore),
      color: COLOR_MAP[finalType] || '#9fb3c8',
      signals: {
        ...(ruleThreat.signals || {}),
        ruleScore,
        aiConfidence: aiResult.confidence,
        aiVerdict: aiResult.type,
        finalScore,
      },
      ai: {
        used: true,
        provider: aiOutcome.providerUsed,
        confidence: aiResult.confidence,
        reasoning: aiResult.reason || 'AI classification applied.',
        enabled: true,
        fallback: aiOutcome.fallback,
        filtered: false,
        type: aiResult.type,
        reason: aiResult.reason || 'AI classification applied.',
      },
    };
  };

  if (!aiEnabled) {
    return buildFallback('No AI provider available', {
      enabled: false,
      fallback: false,
      reasonCode: AI_ERROR_CODES.NO_PROVIDER,
    });
  }

  // Cache reads are free, so they come before every cost gate.
  const cacheKey = buildAiCacheKey(aiCacheKind('classify', mode), ruleThreat);
  const cachedOutcome = readAiCache(cacheKey);
  if (cachedOutcome) {
    incrementAiMetric('cacheHits');
    incrementAiMetric('skippedCache');
    
    const cachedResult = cachedOutcome.result;
    if (!cachedResult) {
      return buildFallback('Cached rule-based fallback', {
        enabled: true,
        fallback: Boolean(cachedOutcome.fallback),
      });
    }

    if (cachedResult.confidence < threshold) {
      return buildFallback(cachedResult.reason || 'Filtered due to low confidence', {
        isFiltered: true,
        enabled: true,
        fallback: Boolean(cachedOutcome.fallback),
        provider: cachedOutcome.providerUsed,
        confidence: cachedResult.confidence,
      });
    }

    return buildAppliedResult(cachedOutcome, cachedResult);
  }
  incrementAiMetric('cacheMisses');

  const aiDecision = shouldAttemptAiForThreat(ruleThreat, explicitRequest);
  if (!aiDecision.shouldCall) {
    incrementAiMetric('skippedLowScore');
    return buildFallback('AI skipped: low score', { enabled: false, fallback: true });
  }

  if (!eligibleForTopN && !explicitRequest) {
    return buildFallback(`Outside top ${AI_TOP_N} by score`, { enabled: false, fallback: true });
  }

  const now = Date.now();
  if (!explicitRequest && isAiThrottled(now)) {
    incrementAiMetric('skippedThrottle');
    return buildFallback('AI skipped: throttled', {
      enabled: true,
      fallback: true,
      reasonCode: AI_ERROR_CODES.THROTTLED,
    });
  }

  incrementAiMetric('totalCalls');
  markAiCallStart(now);
  const aiOutcome = await classifyThreatWithAI(ruleThreat, mode);
  const aiResult = aiOutcome.result;
  // Failures are cached only briefly so one transient error does not blind an IP for 10 minutes.
  if (!aiBudgetStatus(aiOutcome.error?.code)) {
    writeAiCache(cacheKey, aiOutcome, aiResult ? AI_CACHE_TTL_MS : AI_FAILURE_CACHE_TTL_MS);
  }

  if (!aiResult) {
    incrementAiMetric('failedCalls');
    const fallbackReason = aiOutcome?.error?.reason || 'Rule-based fallback';
    return buildFallback(fallbackReason, {
      enabled: aiOutcome.attemptedProviders.length > 0,
      fallback: aiOutcome.fallback,
      reasonCode: aiOutcome?.error?.code || AI_ERROR_CODES.UPSTREAM_HTTP_ERROR,
    });
  }

  incrementAiMetric('successCalls');

  if (aiResult.confidence < threshold) {
    return buildFallback(aiResult.reason || 'Filtered due to low confidence', {
      isFiltered: true,
      enabled: true,
      fallback: aiOutcome.fallback,
      provider: aiOutcome.providerUsed,
      confidence: aiResult.confidence,
    });
  }

  return buildAppliedResult(aiOutcome, aiResult);
}


const threatProviders = createThreatProviders({
  abuseKey: ABUSE_KEY,
  ipinfoKey: IPINFO_KEY,
  otxKey: OTX_KEY,
  shodanKey: SHODAN_KEY,
  usageFile: process.env.PROVIDER_USAGE_FILE || undefined,
});

const SENSOR_NODE = {
  country: 'Unattributed',
  lat: process.env.SENSOR_LAT && Number.isFinite(Number(process.env.SENSOR_LAT)) ? Number(process.env.SENSOR_LAT) : 20,
  lng: process.env.SENSOR_LNG && Number.isFinite(Number(process.env.SENSOR_LNG)) ? Number(process.env.SENSOR_LNG) : 0,
};

const aggregateThreats = createThreatAggregator({
  providers: threatProviders,
  sensor: SENSOR_NODE,
  applyOptionalAiLayer,
  aiTopN: AI_TOP_N,
  abuseRefreshMs: clampNumber(process.env.ABUSE_REFRESH_MS, 10 * 60 * 1000, 24 * 60 * 60 * 1000, 6 * 60 * 60 * 1000),
});
const threatFeed = createThreatFeed({
  aggregate: aggregateThreats,
  onRefreshError: (error) => console.warn('[Threat feed] Refresh failed', { reason: safeErrorDetail(error) }),
});

app.get('/api/health', (req, res) => {
  res.set('Cache-Control', 'no-store');

  const aiSelection = resolveRequestAiSelection(req);
  const activeAiMode = aiSelection.mode;
  const activeAiProvider = aiAccess.authorized(req) && aiAccess.configured ? aiSelection.provider : null;

  const feed = threatFeed.health();
  void threatProviders.refreshQuotas();
  isGeminiRateLimited(); // Prune the rolling windows even while the classifier is idle.
  return res.json({
    status: 'ok',
    cacheAge: feed.cacheAge,
    threatFeed: feed.metrics,
    activeSources: threatProviders.resolveActiveSources(),
    ai: {
      enabled: Boolean(activeAiProvider),
      provider: activeAiProvider || 'none',
      cacheSize: aiCache.size,
      metrics: snapshotAiMetrics(),
    },
    aiProvider: {
      provider: getActiveProvider(),
      keys: {
        gemini: hasGemini,
        openai: hasOpenAI,
      },
      readiness: getActiveProvider() ? "ready" : "no_keys",
      mode: activeAiMode,
      current: activeAiProvider,
      available: AI_PROVIDER_OPTIONS,
    },
    providers: {
      abuseipdb: threatProviders.getProviderHealthLabel('abuseipdb'),
      ipinfo: threatProviders.getProviderHealthLabel('ipinfo'),
      otx: threatProviders.getProviderHealthLabel('otx'),
      shodan: threatProviders.getProviderHealthLabel('shodan')
    },
    usage: threatProviders.usageSnapshot(),
    quotas: {
      ...threatProviders.quotaSnapshot(),
      gemini: {
        configured: hasGemini, used: geminiRateLimit.dayRequests.length, limit: geminiRateLimit.MAX_RPD,
        minuteUsed: geminiRateLimit.minuteRequests.length, minuteLimit: geminiRateLimit.MAX_RPM,
      },
      openai: { configured: hasOpenAI, attempts: openaiAttempts, ...aiQuotas.snapshot('openai') },
      upstash: aiAccess.usage(),
    },
  });
});

app.get('/api/ai/health', (req, res) => {
  res.set('Cache-Control', 'no-store');
  const authorized = aiAccess.authorized(req);
  const aiSelection = resolveRequestAiSelection(req);
  const provider = authorized && aiAccess.configured ? aiSelection.provider : null;
  const model = provider === 'openai'
    ? AI_MODEL
    : provider === 'gemini'
      ? getGeminiModelName()
      : 'none';

  return res.json({
    provider: provider || 'none',
    model,
    geminiConfigured: hasGemini,
    openaiConfigured: hasOpenAI,
    authorized,
    budgetConfigured: authorized && aiAccess.configured,
    manualOnly: Boolean(local),
    aiEnabled: Boolean(provider),
  });
});


async function handleThreatsRequest(req, res) {
  res.set('Cache-Control', 'no-store');
  const aiSelection = resolveRequestAiSelection(req);
  const activeAiMode = !local && aiAccess.authorized(req) && aiAccess.configured ? aiSelection.mode : 'off';
  const threshold = activeAiMode === 'off' ? 70 : aiSelection.threshold;
  threatProviders.warnMissingKeys();

  try {
    return res.json(await threatFeed.get(activeAiMode, threshold));
  } catch (error) {
    return res.status(error.status).json({ error: error.code, attacks: [] });
  }
}

app.get('/api/threats', threatsRateLimiter, handleThreatsRequest);
app.post('/api/threats', threatsRateLimiter, handleThreatsRequest);

// ── Manual AI Analysis Endpoint ────────────────────────────────
app.post('/api/analyze', aiRateLimiter, async (req, res) => {
  const startTime = Date.now();
  const { signals } = req.body || {};
  const ip = sanitizeIpInput(req.body?.ip);

  if (!ip || isPrivateOrBogon(ip)) {
    return res.status(400).json({ error: 'Missing or invalid public ip field' });
  }

  const aiSelection = resolveRequestAiSelection(req);
  const provider = aiSelection.provider;

  if (!provider) {
    console.warn('[Analyze] No AI provider available');
    return res.status(503).json({
      error: 'No AI provider available',
      type: 'LOW',
      confidence: 0,
      reasoning: AI_ERROR_LABELS[AI_ERROR_CODES.NO_PROVIDER],
      reasonCode: AI_ERROR_CODES.NO_PROVIDER,
      reasonDetail: `mode=${aiSelection.mode || 'unknown'}`,
      provider: 'none',
      latencyMs: Date.now() - startTime,
    });
  }

  // Build a normalized threat object for classification
  const abuseScore = clampNumber(signals?.abuseScore, 0, 100, 0);
  const otxHits = toNonNegativeNumber(signals?.otxHits ?? 0);
  const portExposure = toNonNegativeNumber(signals?.portExposure ?? 0);
  const country = sanitizeCountryInput(signals?.country) || 'Unknown';

  const threatPayload = {
    sourceIp: ip,
    sourceCountry: country,
    provider: 'manual',
    score: clampNumber(abuseScore, 0, 100, 0),
    intensity: 5,
    signals: { abuseScore, otxHits, portExposure },
  };

  // Check AI cache first
  const cacheKey = buildAiCacheKey(aiCacheKind('analyze', aiSelection.mode), { sourceIp: ip, signals: { abuseScore, otxHits, portExposure } });
  const cached = readAiCache(cacheKey);
  if (cached?.result) {
    console.log(`[Analyze] Cache hit for ${ip}`);
    incrementAiMetric('cacheHits');
    return res.json({
      type: cached.result.type || 'LOW',
      confidence: cached.result.confidence || 0,
      reasoning: cached.result.reason || cached.result.reasoning || '',
      provider: cached.providerUsed || provider,
      latencyMs: Date.now() - startTime,
      cached: true,
    });
  }

  console.log(`[Analyze] Manual AI request for ${ip} via ${provider}`);
  incrementAiMetric('totalCalls');
  incrementAiMetric('cacheMisses');

  try {
    const aiOutcome = await classifyThreatWithAI(threatPayload, aiSelection.mode);

    if (aiOutcome.result) {
      incrementAiMetric('successCalls');
      // Cache for 5 minutes
      writeAiCache(cacheKey, aiOutcome, AI_CACHE_TTL_MS);

      console.log(`[Analyze] Success: type=${aiOutcome.result.type} confidence=${aiOutcome.result.confidence} provider=${aiOutcome.providerUsed}`);
      return res.json({
        type: aiOutcome.result.type || 'LOW',
        confidence: aiOutcome.result.confidence || 0,
        reasoning: aiOutcome.result.reason || aiOutcome.result.reasoning || '',
        provider: aiOutcome.providerUsed || provider,
        latencyMs: Date.now() - startTime,
        cached: false,
      });
    }

    incrementAiMetric('failedCalls');
    console.warn(`[Analyze] AI returned no result for ${ip} (attempted: ${aiOutcome.attemptedProviders.join(',')})`);
    return res.status(aiBudgetStatus(aiOutcome?.error?.code) || 502).json({
      error: 'AI classification failed',
      type: 'LOW',
      confidence: 0,
      reasoning: aiOutcome?.error?.reason || 'AI provider did not return a valid classification.',
      reasonCode: aiOutcome?.error?.code || AI_ERROR_CODES.UPSTREAM_HTTP_ERROR,
      reasonDetail: aiOutcome?.error?.detail || null,
      provider: aiOutcome?.error?.provider || 'none',
      latencyMs: Date.now() - startTime,
      attemptedProviders: aiOutcome.attemptedProviders,
    });
  } catch (err) {
    incrementAiMetric('failedCalls');
    console.error(`[Analyze] Error for ${ip}:`, err.message);
    return res.status(500).json({
      error: 'Internal error during AI classification',
      type: 'LOW',
      confidence: 0,
      reasoning: AI_ERROR_LABELS[AI_ERROR_CODES.NETWORK_ERROR],
      reasonCode: AI_ERROR_CODES.NETWORK_ERROR,
      reasonDetail: safeErrorDetail(err),
      provider: 'none',
      latencyMs: Date.now() - startTime,
    });
  }
});

// ── Incident Report Endpoint ───────────────────────────────────
function buildReport(threat) {
  const reportSources = Array.isArray(threat.signals?.usedSources)
    ? threat.signals.usedSources
    : Array.isArray(threat.signals?.sourcesUsed)
      ? threat.signals.sourcesUsed
      : [];

  const reportSourceStatus = normalizeSourceStatus(
    threat.sources || threat.signals?.sourceStatus || {},
    threat.signals || {}
  );

  return {
    ip: sanitizeIpInput(threat.sourceIp || threat.ip),
    sourceCountry: sanitizeCountryInput(threat.sourceCountry),
    timestamp: Number.isFinite(new Date(threat.timestamp).getTime()) ? new Date(threat.timestamp).toISOString() : new Date().toISOString(),
    classification: sanitizeClassificationInput(threat.classification),
    score: clampNumber(threat.score, 0, 100, 0),
    signals: {
      abuseScore: clampNumber(threat.signals?.abuseScore, 0, 100, 0),
      otxHits: sanitizeCount(threat.signals?.otxHits),
      portExposure: sanitizeCount(threat.signals?.portExposure),
      sourceStatus: reportSourceStatus,
    },
    sources: reportSources.slice(0, 8).map((source) => String(source).slice(0, 32)),
    sources_status: reportSourceStatus,
    ai: {
      used: Boolean(threat.ai?.used),
      confidence: typeof threat.ai?.confidence === 'number' ? threat.ai.confidence : null,
      reasoning: threat.ai?.reason ? String(threat.ai.reason).slice(0, 280) : null
    },
    ai_summary: emptyAiSummary(),
  };
}

app.post('/api/report', aiRateLimiter, async (req, res) => {
  const threat = req.body && req.body.threat;
  if (!threat || typeof threat !== 'object') {
    return res.status(400).json({ error: 'Missing or invalid threat object in request body' });
  }
  if (!sanitizeIpInput(threat.sourceIp || threat.ip)) {
    return res.status(400).json({ error: 'Threat must include a valid source IP' });
  }

  try {
    const aiSelection = resolveRequestAiSelection(req);
    const aiSummaryResult = await generateAiReportSummary(threat, aiSelection.mode);
    const budgetStatus = aiBudgetStatus(aiSummaryResult?.reasonCode);
    if (budgetStatus) return res.status(budgetStatus).json({ error: aiSummaryResult.reasonCode });

    const report = buildReport(threat);
    report.ai_summary = aiSummaryResult?.summary
      ? {
        used: true,
        executive_summary: aiSummaryResult.summary.executive_summary,
        technical_analysis: aiSummaryResult.summary.technical_analysis,
        risk_level: aiSummaryResult.summary.risk_level,
        recommended_action: aiSummaryResult.summary.recommended_action,
        reason_code: AI_REPORT_REASON_CODES.NONE,
        reason_detail: null,
        attempted_providers: Array.isArray(aiSummaryResult.attemptedProviders)
          ? aiSummaryResult.attemptedProviders
          : [],
        provider: aiSummaryResult.provider || aiSelection.provider || null,
      }
      : emptyAiSummary(
        aiSummaryResult?.reasonCode || AI_REPORT_REASON_CODES.INTERNAL_ERROR,
        aiSummaryResult?.reasonDetail || null,
        aiSummaryResult?.attemptedProviders || []
      );

    return res.json(report);
  } catch (err) {
    console.error('[Report] generation failed:', err?.stack || err);
    return res.status(500).json({ error: 'Failed to generate report' });
  }
});

app.use((req, res) => {
  res.status(404).json({ error: 'not_found' });
});

app.use((err, req, res, next) => {
  if (res.headersSent) return next(err);
  if (err?.type === 'entity.parse.failed') return res.status(400).json({ error: 'invalid_json' });
  if (err?.type === 'entity.too.large') return res.status(413).json({ error: 'payload_too_large' });
  console.error('[Server] Unhandled error:', err?.stack || err);
  return res.status(500).json({ error: 'internal_error' });
});

process.on('unhandledRejection', (reason) => {
  console.error('[Server] Unhandled rejection:', reason?.stack || reason);
});

// ── Start ────────────────────────────────────────────────────
if (require.main === module) {
  const server = app.listen(PORT, ...(local ? [local.HOST] : []), () => {
    console.log(`Threat API running on http://${local ? local.HOST : 'localhost'}:${PORT}`);
  });

  const shutdown = (signal) => {
    console.log(`[Server] ${signal} received, shutting down`);
    server.close(() => process.exit(0));
    setTimeout(() => process.exit(1), 5000).unref();
  };
  process.on('SIGINT', () => shutdown('SIGINT'));
  process.on('SIGTERM', () => shutdown('SIGTERM'));
}

module.exports = { app, geminiRateLimit, scrubSecrets, safeErrorDetail, isPrivateOrBogon, calculateThreatScore, classifyFromScore, finalizeAttacks, sanitizeCountryInput, sanitizeIpInput, sanitizeClassificationInput, applyOptionalAiLayer, parseAiJson, normalizeAiResponse };
