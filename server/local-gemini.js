const fs = require('node:fs');
const { AiBudgetError } = require('./ai-access');

const HOST = '127.0.0.1';
const PORT = 4878;
const authority = HOST + ':' + PORT;

// Single-user preview only. Never select this mode through an environment
// variable, proxy header or request. The listener binds exclusively to loopback.
function trusted(req) {
  return req.socket.remoteAddress === HOST && req.get('host') === authority;
}

function authorized(req) {
  if (!trusted(req) || req.get('sec-fetch-site') !== 'same-origin') return false;
  if (req.method === 'GET') return ['/api/health', '/api/ai/health'].includes(req.path);
  return req.method === 'POST' && ['/api/analyze', '/api/report'].includes(req.path)
    && req.get('origin') === 'http://' + authority && Boolean(req.get('x-ai-provider'));
}

function requireAuthorization(req, res, next) {
  res.set('Cache-Control', 'no-store');
  if (!authorized(req)) return res.status(403).json({ error: 'local_dashboard_required' });
  next();
}

function createLocalGeminiAccess(file, clock = Date.now) {
  const limits = { MAX_RPM: 5, MAX_RPD: 20, minuteRequests: [], dayRequests: [] };
  function prune(now) {
    limits.dayRequests = limits.dayRequests.filter(time => now - time < 86400000);
    limits.minuteRequests = limits.dayRequests.filter(time => now - time < 60000);
  }

  try {
    const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
    if (!Array.isArray(saved) || !saved.every(time => Number.isSafeInteger(time) && time > 0)) {
      throw new Error('Invalid counter');
    }
    limits.dayRequests = saved;
    prune(clock());
  } catch (error) {
    if (error.code !== 'ENOENT') throw new AiBudgetError('ai_budget_unavailable');
  }

  // The fixed port permits one local instance. Reserve before sending, with
  // no await between checking and persisting, including on concurrent clicks.
  function reserve(operation, provider) {
    if (provider !== 'gemini' || !['classify', 'report'].includes(operation)) {
      throw new AiBudgetError('ai_budget_unavailable');
    }
    const now = clock();
    prune(now);
    if (limits.dayRequests.length >= limits.MAX_RPD || limits.minuteRequests.length >= limits.MAX_RPM) {
      throw new AiBudgetError('throttled');
    }
    const next = [...limits.dayRequests, now];
    try {
      fs.writeFileSync(file + '.tmp', JSON.stringify(next), { mode: 0o600 });
      fs.renameSync(file + '.tmp', file);
    } catch {
      throw new AiBudgetError('ai_budget_unavailable');
    }
    limits.dayRequests = next;
    limits.minuteRequests.push(now);
  }

  return { limits, authorized, requireAuthorization, reserve, configured: true,
    usage: () => ({ configured: false, attempts: 0 }) };
}

module.exports = { createLocalGeminiAccess, trusted, HOST, PORT };
