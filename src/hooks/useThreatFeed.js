import { useCallback, useEffect, useState } from 'react';
import { ApiError, apiFetch, isAbortError } from '../lib/api';
import { mergeAttackBuffer, normalizeAttackBatch } from '../lib/threat-normalize';

export const POLL_INTERVAL_MS = 8000;
const MAX_BACKOFF_MS = 60000;
const FEED_TIMEOUT_MS = 17000;
const HEALTH_TIMEOUT_MS = 4000;
export const AI_CONFIDENCE_THRESHOLD = 70;
export const HISTORY_WINDOW_MS = 10 * 60 * 1000;

/**
 * Polls the threat API. Requests never overlap, are aborted on change/unmount, back off
 * after failures, and pause while the tab is hidden.
 * status: 'connecting' | 'live' | 'degraded' | 'stale' | 'offline'
 */
export function useThreatFeed({ enabled, provider, aiToken }) {
  const [buffer, setBuffer] = useState({ attacks: [], degraded: false });
  const [health, setHealth] = useState(null);
  const [aiHealth, setAiHealth] = useState(null);
  const [status, setStatus] = useState('connecting');
  const [error, setError] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);
  const [history, setHistory] = useState([]);
  const [meta, setMeta] = useState({ cached: false, degraded: false, degradedReason: null });
  const [refreshToken, setRefreshToken] = useState(0);

  const refresh = useCallback(() => setRefreshToken((value) => value + 1), []);

  useEffect(() => {
    if (!enabled) return undefined;

    const controller = new AbortController();
    const { signal } = controller;
    const headers = {
      'X-AI-Provider': provider,
      'X-AI-Threshold': String(AI_CONFIDENCE_THRESHOLD),
    };

    let timer = null;
    let failures = 0;
    let inFlight = false;
    let disposed = false;
    const pendingHealth = new Set();

    const schedule = (delay) => {
      if (disposed) return;
      clearTimeout(timer);
      timer = setTimeout(tick, delay);
    };

    async function pollHealth(path, update) {
      if (pendingHealth.has(path)) return;
      pendingHealth.add(path);
      try {
        const data = await apiFetch(path, { signal, headers, aiToken, timeoutMs: HEALTH_TIMEOUT_MS });
        if (!disposed) update(data);
      } catch {
        if (!disposed && path === '/health') {
          setHealth(previous => ({ ...previous, stale: true }));
        }
        if (!disposed && path === '/ai/health') setAiHealth(null);
      } finally {
        pendingHealth.delete(path);
      }
    }

    async function tick() {
      if (disposed || inFlight) return;
      if (document.hidden) {
        schedule(POLL_INTERVAL_MS);
        return;
      }

      inFlight = true;
      void pollHealth('/health', setHealth);
      void pollHealth('/ai/health', setAiHealth);
      try {
        const data = await apiFetch('/threats', { signal, headers, aiToken, timeoutMs: FEED_TIMEOUT_MS });
        if (disposed) return;
        if (!Array.isArray(data?.attacks)) {
          throw new ApiError('The API returned an invalid threat feed.', { code: 'invalid_response' });
        }

        const observedAt = Date.now();
        const stale = Boolean(data.stale);
        const cached = Boolean(data.cached) || stale;
        const degraded = Boolean(data.degraded);
        const cacheAge = data.cacheAgeMs;
        const incoming = normalizeAttackBatch(data.attacks).filter(attack => !attack.synthetic);
        const snapshot = degraded ? incoming.map((attack) => ({ ...attack, sample: true })) : incoming;
        setBuffer(previous => {
          const current = previous.degraded === degraded ? previous.attacks : [];
          const attacks = mergeAttackBuffer(current, snapshot);
          // Compare only the bounded display buffer. A cached response may still
          // differ after a policy change, expiry or a switch to sample data.
          if (cached && previous.degraded === degraded &&
              JSON.stringify(previous.attacks) === JSON.stringify(attacks)) return previous;
          return { attacks, degraded };
        });

        if (!cached && !degraded) {
          setHistory((previous) => [
            ...previous.filter((item) => observedAt - item.timestamp <= HISTORY_WINDOW_MS),
            ...incoming.map((attack) => ({ timestamp: observedAt, classification: attack.classification })),
          ]);
        }

        setMeta({ cached, degraded, degradedReason: data.degradedReason || null });
        setStatus(stale ? 'stale' : degraded ? 'degraded' : 'live');
        setError(null);
        setLastUpdated((previous) => Number.isFinite(cacheAge)
          ? observedAt - Math.max(0, cacheAge)
          : cached ? previous : observedAt);
        failures = stale ? failures + 1 : 0;
      } catch (reason) {
        if (disposed || isAbortError(reason)) return;
        failures += 1;
        setStatus('offline');
        setError(reason);
        setBuffer((previous) => ({ ...previous, attacks: mergeAttackBuffer(previous.attacks, []) }));
      } finally {
        inFlight = false;
        const delay = failures === 0
          ? POLL_INTERVAL_MS
          : Math.min(MAX_BACKOFF_MS, POLL_INTERVAL_MS * 2 ** Math.min(failures, 4));
        schedule(delay);
      }
    }

    const onVisibility = () => {
      if (!document.hidden && !inFlight) schedule(0);
    };
    document.addEventListener('visibilitychange', onVisibility);

    tick();

    return () => {
      disposed = true;
      controller.abort();
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', onVisibility);
    };
  }, [enabled, provider, aiToken, refreshToken]);

  return { attacks: buffer.attacks, history, health, aiHealth, status, error, lastUpdated, meta, refresh };
}
