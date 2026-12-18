import { expect, it, vi } from 'vitest';
import { createThreatAggregator } from './threat-aggregation';

const sensor = { lat: 20, lng: 0, country: 'Unattributed' };
const geo = { sourceLat: 48, sourceLng: 2, sourceCountry: 'France' };
const entry = (ipAddress, abuseConfidenceScore) => ({ ipAddress, abuseConfidenceScore, countryCode: 'FR' });

function fixture(overrides = {}) {
  const providers = {
    hasBlacklist: true,
    fetchAbuseBlacklist: vi.fn().mockResolvedValue({ ok: true, reason: 'ok', entries: [entry('8.8.8.8', 80)] }),
    enrichIp: vi.fn().mockResolvedValue({ otx: null, shodan: null, geo }),
    getProviderBaselineSourceStatus: () => 'failed',
    ...overrides,
  };
  const classifier = vi.fn(async (threat) => threat);
  const aggregate = createThreatAggregator({ providers, sensor, applyOptionalAiLayer: classifier, aiTopN: 1, abuseRefreshMs: 1000 });
  return { aggregate, providers, classifier };
}

it('shares blacklist and enrichment lookups across concurrent AI policies', async () => {
  const { aggregate, providers, classifier } = fixture();
  const [publicFeed, authorizedFeed] = await Promise.all([aggregate('off', 70), aggregate('auto', 80)]);
  for (const feed of [publicFeed, authorizedFeed]) {
    expect(feed).toMatchObject({ degraded: false, sourcesUsed: ['abuseipdb'] });
    expect(feed.attacks).toHaveLength(1);
    expect(feed.attacks[0]).toMatchObject({ sourceIp: '8.8.8.8', score: 80, classification: 'DDOS', targetLat: 20 });
  }
  expect(providers.fetchAbuseBlacklist).toHaveBeenCalledOnce();
  expect(providers.enrichIp).toHaveBeenCalledOnce();
  expect(classifier.mock.calls.map(([, mode, threshold]) => [mode, threshold])).toEqual(expect.arrayContaining([['off', 70], ['auto', 80]]));
});

it('keeps scoring with partial sources and retries a failed enrichment on the next cycle', async () => {
  const { aggregate, providers, classifier } = fixture({
    fetchAbuseBlacklist: vi.fn().mockResolvedValue({ ok: true, reason: 'ok', entries: [entry('8.8.8.8', 90), entry('1.1.1.1', 65)] }),
    enrichIp: vi.fn().mockRejectedValueOnce(new Error('lookup failed')).mockResolvedValue({ otx: null, shodan: null, geo }),
  });
  const first = await aggregate('auto', 70);
  expect(first.attacks.map(({ sourceIp }) => sourceIp)).toEqual(['1.1.1.1']);
  const next = await aggregate('auto', 70);
  expect(next.attacks.map(({ sourceIp, score }) => [sourceIp, score])).toEqual([['8.8.8.8', 90], ['1.1.1.1', 65]]);
  expect(providers.enrichIp).toHaveBeenCalledTimes(3);
  expect(classifier.mock.calls.slice(1).map(([threat, , , options]) => [threat.sourceIp, options.eligibleForTopN])).toEqual(expect.arrayContaining([['8.8.8.8', true], ['1.1.1.1', false]]));
});
