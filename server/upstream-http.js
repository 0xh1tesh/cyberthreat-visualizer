function isProviderTimeoutError(err) {
  if (err?.name === 'AbortError' || err?.name === 'TimeoutError' || err?.code === 'ETIMEDOUT') return true;
  const message = String(err?.message || '').toLowerCase();
  return message.includes('timed out');
}

function fetchWithTimeout(url, options = {}, timeoutMs = 4000) {
  // The deadline stays attached while the caller reads the response body.
  return fetch(url, { ...options, signal: AbortSignal.timeout(timeoutMs) });
}

module.exports = { fetchWithTimeout, isProviderTimeoutError };
