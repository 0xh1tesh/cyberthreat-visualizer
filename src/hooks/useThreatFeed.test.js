// @vitest-environment jsdom
import { act, cleanup, renderHook, waitFor } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { useThreatFeed } from './useThreatFeed';
import { toNewThreat } from '../lib/threat-normalize';

const attack = (sourceIp) => ({
  sourceIp,
  sourceLat: 52.2,
  sourceLng: 21,
  targetLat: 20,
  targetLng: 0,
  classification: 'SCAN',
  timestamp: Date.now(),
});

let nextFeed;

beforeEach(() => {
  vi.spyOn(document, 'hidden', 'get').mockReturnValue(false);
  vi.stubGlobal('fetch', vi.fn(async (url) => ({
    ok: true,
    json: async () => url.endsWith('/threats') ? nextFeed : {},
  })));
});

afterEach(() => {
  cleanup();
  vi.useRealTimers();
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

it('identifies a stale snapshot and uses its age for the last refresh', async () => {
  nextFeed = { attacks: [attack('8.8.4.4')], cached: true, stale: true, cacheAgeMs: 30_000 };
  const { result } = renderHook(() => useThreatFeed({ enabled: true, provider: 'off' }));

  await waitFor(() => expect(result.current.status).toBe('stale'));
  expect(Date.now() - result.current.lastUpdated).toBeGreaterThanOrEqual(30_000);
  expect(result.current.history).toEqual([]);
});

it('keeps sample IPs out of the live buffer and observation history', async () => {
  nextFeed = { attacks: [attack('8.8.4.4')] };
  const { result } = renderHook(() => useThreatFeed({ enabled: true, provider: 'off' }));
  await waitFor(() => expect(result.current.status).toBe('live'));

  nextFeed = { attacks: [{ ...attack('1.1.1.1'), provider: 'otx' }], degraded: true };
  act(() => result.current.refresh());
  await waitFor(() => expect(result.current.status).toBe('degraded'));
  expect(result.current.attacks.map(({ sourceIp }) => sourceIp)).toEqual(['1.1.1.1']);
  expect(toNewThreat(result.current.attacks[0]).source).toBe('SEED');
  expect(result.current.history).toHaveLength(1);

  nextFeed = { attacks: [attack('8.8.8.8')] };
  act(() => result.current.refresh());
  await waitFor(() => expect(result.current.status).toBe('live'));
  expect(result.current.attacks.map(({ sourceIp }) => sourceIp)).toEqual(['8.8.8.8']);
  expect(result.current.history).toHaveLength(2);
});

it('treats a successful HTTP response with an invalid feed shape as unavailable', async () => {
  nextFeed = null;
  const { result } = renderHook(() => useThreatFeed({ enabled: true, provider: 'off' }));

  await waitFor(() => expect(result.current.status).toBe('offline'));
  expect(result.current.lastUpdated).toBeNull();
});

it('shows a ready feed while the provider health requests are still pending', async () => {
  vi.stubGlobal('fetch', vi.fn(async (url) => {
    if (!url.endsWith('/threats')) return new Promise(() => {});
    return { ok: true, json: async () => ({ attacks: [attack('8.8.4.4')] }) };
  }));

  const { result } = renderHook(() => useThreatFeed({ enabled: true, provider: 'off' }));
  await waitFor(() => expect(result.current.status).toBe('live'));
  expect(result.current.attacks).toHaveLength(1);
  expect(result.current.health).toBeNull();
});

it('leaves the connecting state when a feed request exceeds its deadline', async () => {
  vi.useFakeTimers();
  vi.stubGlobal('fetch', vi.fn(async (url, { signal }) => {
    if (!url.endsWith('/threats')) return { ok: true, json: async () => ({}) };
    return new Promise((_, reject) => {
      signal.addEventListener('abort', () => reject(signal.reason), { once: true });
    });
  }));

  const { result } = renderHook(() => useThreatFeed({ enabled: true, provider: 'off' }));
  await act(() => vi.advanceTimersByTimeAsync(17000));
  expect(result.current.status).toBe('offline');
  expect(result.current.error.code).toBe('timeout');
});

it('excludes synthetic events from live history and caps the visible burst', async () => {
  const burst = Array.from({ length: 1000 }, (_, i) => attack(`192.0.${Math.floor(i / 250)}.${i % 250 + 1}`));
  nextFeed = { attacks: [...burst, { ...attack('192.0.10.1'), synthetic: true }] };
  const { result } = renderHook(() => useThreatFeed({ enabled: true, provider: 'off' }));
  await waitFor(() => expect(result.current.status).toBe('live'));
  expect(result.current.attacks).toHaveLength(24);
  expect(result.current.attacks.some(event => event.synthetic)).toBe(false);
  expect(result.current.history).toHaveLength(1000);
});

it('flags stale account readings while the threat feed continues to work', async () => {
  nextFeed = { attacks: [] };
  const { result } = renderHook(() => useThreatFeed({ enabled: true, provider: 'off' }));
  await waitFor(() => expect(result.current.health).toBeTruthy());
  vi.stubGlobal('fetch', vi.fn(async url => {
    if (url.endsWith('/health')) throw new Error('unavailable');
    return { ok: true, json: async () => nextFeed };
  }));
  act(() => result.current.refresh());
  await waitFor(() => expect(result.current.health?.stale).toBe(true));
  expect(result.current.status).toBe('live');
});

it('reuses the globe input when a cached batch is unchanged', async () => {
  nextFeed = { attacks: [{ ...attack('8.8.4.4'), timestamp: Date.now() }] };
  const { result } = renderHook(() => useThreatFeed({ enabled: true, provider: 'off' }));
  await waitFor(() => expect(result.current.status).toBe('live'));
  const previous = result.current.attacks;
  nextFeed.cached = true;
  act(() => result.current.refresh());
  await waitFor(() => expect(result.current.meta.cached).toBe(true));
  expect(result.current.attacks).toBe(previous);
});
