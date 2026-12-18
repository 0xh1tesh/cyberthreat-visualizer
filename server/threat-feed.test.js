import { expect, it, vi } from 'vitest';
import { createThreatFeed } from './threat-feed';

const live = { attacks: [{ id: 'ip-8.8.8.8' }], degraded: false, sourcesUsed: ['abuseipdb'] };

it('shares an in-flight refresh and caches its result for the same AI policy', async () => {
  let resolve;
  const aggregate = vi.fn(() => new Promise((done) => { resolve = done; }));
  const feed = createThreatFeed({ aggregate });
  const first = feed.get('auto', 70);
  const second = feed.get('auto', 70);
  await Promise.resolve();
  expect(aggregate).toHaveBeenCalledOnce();
  resolve(live);
  await expect(first).resolves.toMatchObject({ ...live, cached: false, stale: false });
  await expect(second).resolves.toMatchObject({ ...live, cached: false, stale: false });
  await expect(feed.get('auto', 70)).resolves.toMatchObject({ ...live, cached: true, stale: false });
  expect(feed.health().metrics).toMatchObject({ refreshes: 1, coalesced: 1, freshHits: 1, inFlight: 0 });
});

it('serves a bounded stale snapshot after provider failure and never crosses AI policies', async () => {
  let now = 0;
  const aggregate = vi.fn().mockResolvedValueOnce(live).mockRejectedValue(new Error('provider unavailable'));
  const feed = createThreatFeed({ aggregate, now: () => now, ttlMs: 60, staleMs: 300 });
  await feed.get('auto');

  now = 60;
  await expect(feed.get('auto')).resolves.toMatchObject({ ...live, cached: true, stale: true, cacheAgeMs: 60 });
  await expect(feed.get('gemini')).rejects.toMatchObject({ code: 'aggregation_failed' });
  await expect(feed.get('off')).rejects.toMatchObject({ code: 'aggregation_failed' });
  await expect(feed.get('auto', 70.1)).rejects.toMatchObject({ code: 'aggregation_failed' });

  now = 300;
  await expect(feed.get('auto')).rejects.toMatchObject({ status: 502 });
  expect(feed.health().metrics.staleHits).toBe(1);
});

it('caches a valid empty cycle and keeps degraded empty replies from replacing usable data', async () => {
  let now = 0;
  const empty = { attacks: [], degraded: false };
  const degraded = { attacks: [], degraded: true, degradedReason: 'disabled' };
  const aggregate = vi.fn().mockResolvedValueOnce(empty).mockResolvedValueOnce(live).mockResolvedValue(degraded);
  const feed = createThreatFeed({ aggregate, now: () => now, ttlMs: 60 });
  await expect(feed.get('off')).resolves.toMatchObject({ ...empty, cached: false });
  await expect(feed.get('off')).resolves.toMatchObject({ ...empty, cached: true });
  await feed.get('gemini');

  now = 60;
  await expect(feed.get('gemini')).resolves.toMatchObject({ ...live, stale: true });
  await expect(feed.get('openai')).resolves.toMatchObject({ ...degraded, cached: false });
});

it('bounds concurrent work and lets a refresh finish after the client deadline', async () => {
  let resolve;
  const aggregate = vi.fn(() => new Promise((done) => { resolve = done; }));
  const feed = createThreatFeed({ aggregate, timeoutMs: 10, maxInFlight: 1 });
  const first = feed.get('off');
  const timedOut = expect(first).rejects.toMatchObject({ code: 'aggregation_timeout', status: 504 });
  await expect(feed.get('auto')).rejects.toMatchObject({ code: 'aggregation_busy', status: 503 });
  await timedOut;
  expect(feed.health().metrics).toMatchObject({ inFlight: 1, timeouts: 1, busy: 1 });

  const second = feed.get('off');
  resolve(live);
  await expect(second).resolves.toMatchObject({ ...live, cached: false });
  await expect(feed.get('off')).resolves.toMatchObject({ ...live, cached: true });
  expect(aggregate).toHaveBeenCalledOnce();
});
