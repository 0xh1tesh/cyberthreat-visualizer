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
