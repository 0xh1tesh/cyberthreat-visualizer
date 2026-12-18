// In dev and preview, Vite proxies /api to the Express server. Set VITE_API_BASE to
// an absolute URL (e.g. https://api.example.com/api) when the API is hosted elsewhere.
export const API_BASE = String(import.meta.env?.VITE_API_BASE || '/api').replace(/\/+$/, '');

export class ApiError extends Error {
  constructor(message, { status = 0, code = null, data = null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.data = data;
  }
}

function requestDeadline(signal, timeoutMs) {
  if (!timeoutMs) return { signal, stop: () => {} };
  const controller = new AbortController();
  const cancel = () => controller.abort(signal.reason);
  if (signal?.aborted) cancel();
  else signal?.addEventListener('abort', cancel, { once: true });
  const timer = setTimeout(() => controller.abort(new DOMException('The API request timed out.', 'TimeoutError')), timeoutMs);
  return {
    signal: controller.signal,
    stop: () => {
      clearTimeout(timer);
      signal?.removeEventListener('abort', cancel);
    },
  };
}

export async function apiFetch(path, { signal, method = 'GET', headers = {}, body, aiToken, timeoutMs } = {}) {
  const deadline = requestDeadline(signal, timeoutMs);
  try {
    return await fetchJson(path, { signal: deadline.signal, method, headers, body, aiToken });
  } finally {
    deadline.stop();
  }
}

function checkCancellation(signal) {
  if (signal?.reason?.name === 'TimeoutError') throw new ApiError('The API request timed out.', { code: 'timeout' });
  if (signal?.aborted) throw signal.reason;
}

async function fetchJson(path, { signal, method, headers, body, aiToken }) {
  let response;
  try {
    response = await fetch(`${API_BASE}${path}`, {
      method,
      signal,
      ...(aiToken ? { redirect: 'error' } : {}),
      headers: {
        Accept: 'application/json',
        ...(body !== undefined ? { 'Content-Type': 'application/json' } : {}),
        ...headers,
        ...(aiToken ? { Authorization: `Bearer ${aiToken}` } : {}),
      },
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch (err) {
    checkCancellation(signal);
    if (err?.name === 'AbortError') throw err;
    throw new ApiError('Network error', { code: 'network_error' });
  }

  let data = null;
  try {
    data = await response.json();
  } catch {
    checkCancellation(signal);
    data = null;
  }

  if (!response.ok) {
    throw new ApiError(data?.error || `HTTP ${response.status}`, {
      status: response.status,
      code: data?.reasonCode || data?.error || null,
      data,
    });
  }
  return data;
}

export const isAbortError = (err) => err?.name === 'AbortError';

export function describeApiError(err) {
  if (!err) return 'Unknown error';
  if (err.code === 'ai_budget_exhausted') return 'The daily AI budget has been reached. It resets at midnight UTC.';
  if (err.code === 'ai_budget_unavailable') return 'The AI budget is unavailable. Try again later.';
  if (err.code === 'ai_access_unavailable') return 'AI access is not configured on the server.';
  if (err.code === 'ai_authorization_required') return 'Enter a valid AI access token in Overview.';
  if (err.status === 429) return 'Too many requests. Try again in a minute.';
  if (err.code === 'network_error') return 'Cannot reach the API server.';
  const reason = String(err.code || '').toLowerCase();
  if (reason === 'invalid_model') return 'The configured AI model is invalid.';
  if (reason === 'timeout') return 'The AI provider timed out.';
  if (reason === 'throttled') return 'The AI provider is throttled.';
  if (reason === 'no_provider') return 'No AI provider is configured.';
  if (err.status >= 500) return 'The API server reported an error.';
  return 'Request failed.';
}
