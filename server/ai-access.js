const { createHash, timingSafeEqual } = require('node:crypto');

// Redis owns both the clock and the counter. A single atomic reservation covers
// every replica, provider and endpoint that uses this key.
const RESERVE_SPEND = `
local day = math.floor(tonumber(redis.call('TIME')[1]) / 86400)
local cost = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local value = redis.call('GET', KEYS[1])
local used = 0
if value then
  local stored_day, stored_used = string.match(value, '^(%d+):(%d+)$')
  if not stored_day or tonumber(stored_day) > day then
    return redis.error_reply('Invalid AI budget state')
  end
  if tonumber(stored_day) == day then used = tonumber(stored_used) end
end
if cost > limit - used then return 0 end
redis.call('SET', KEYS[1], string.format('%d:%d', day, used + cost))
return 1
`;

const digest = (value) => createHash('sha256').update(value).digest();

function positiveInteger(value) {
  if (!/^\d+$/.test(value || '')) return null;
  const number = Number(value);
  return Number.isSafeInteger(number) && number > 0 ? number : null;
}

function redisEndpoint(value) {
  try {
    const url = new URL(value);
    if (url.protocol === 'https:' && !url.username && !url.password && url.pathname === '/' && !url.search && !url.hash) {
      return url.href;
    }
  } catch {
    // Invalid or absent settings disable paid requests.
  }
  return null;
}

class AiBudgetError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

function createAiAccess(env) {
  const token = env.AI_ACCESS_TOKEN?.trim();
  const tokenHash = /^[A-Za-z0-9_-]{32,128}$/.test(token || '') ? digest(token) : null;
  const endpoint = redisEndpoint(env.UPSTASH_REDIS_REST_URL);
  const redisToken = env.UPSTASH_REDIS_REST_TOKEN?.trim();
  const budgetKey = env.AI_BUDGET_REDIS_KEY?.trim() || 'cyberthreat-visualizer:ai-spend:v1';
  const limit = positiveInteger(env.AI_DAILY_BUDGET_MICRO_USD);
  const costs = {
    classify: positiveInteger(env.AI_CLASSIFY_COST_MICRO_USD),
    report: positiveInteger(env.AI_REPORT_COST_MICRO_USD),
  };
  const configured = Boolean(tokenHash && endpoint && redisToken && limit && costs.classify && costs.report);

  function authorized(req) {
    const token = /^Bearer ([A-Za-z0-9_-]{32,128})$/i.exec(req.get('Authorization') || '')?.[1];
    return Boolean(tokenHash && token && timingSafeEqual(digest(token), tokenHash));
  }

  function requireAuthorization(req, res, next) {
    res.set('Cache-Control', 'no-store');
    if (!tokenHash) return res.status(503).json({ error: 'ai_access_unavailable' });
    if (!authorized(req)) {
      res.set('WWW-Authenticate', 'Bearer realm="Threat Globe AI"');
      return res.status(401).json({ error: 'ai_authorization_required' });
    }
    next();
  }

  let commands = 0;
  async function reserve(operation) {
    const cost = costs[operation];
    if (!configured || !cost) throw new AiBudgetError('ai_budget_unavailable');
    let result;
    try {
      commands++;
      const response = await fetch(endpoint, {
        method: 'POST',
        headers: { Authorization: `Bearer ${redisToken}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(['EVAL', RESERVE_SPEND, 1, budgetKey, cost, limit]),
        redirect: 'error',
        signal: AbortSignal.timeout(1500),
      });
      if (response.ok) ({ result } = await response.json());
    } catch {
      // A lost response may already have reserved funds. Never retry or call the provider.
    }
    if (result === 0) throw new AiBudgetError('ai_budget_exhausted');
    if (result !== 1) throw new AiBudgetError('ai_budget_unavailable');
  }

  const usage = () => ({ configured: Boolean(endpoint && redisToken), attempts: commands });
  return { authorized, configured, requireAuthorization, reserve, usage };
}

module.exports = { AiBudgetError, createAiAccess };
