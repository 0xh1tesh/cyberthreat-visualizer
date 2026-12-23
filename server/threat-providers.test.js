import { afterEach, expect, it, vi } from 'vitest';
import { createThreatProviders } from './threat-providers';

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it('times out while reading a stalled provider body and keeps the other provider results', async () => {
  vi.spyOn(console, 'warn').mockImplementation(() => {});
  vi.stubGlobal('fetch', vi.fn(async (url, { signal }) => {
    if (String(url).startsWith('https://api.shodan.io/')) {
      return { ok: true, json: async () => ({ country_code: 'FR', country_name: 'France', latitude: 48, longitude: 2, ports: [443] }) };
    }
    return {
      ok: true,
      json: () => new Promise((_, reject) => {
        if (signal.aborted) reject(signal.reason);
        else signal.addEventListener('abort', () => reject(signal.reason), { once: true });
      }),
    };
  }));
  const providers = createThreatProviders({ shodanKey: 'test-shodan-key', usageFile: null, timeoutMs: 25 });

  const enriched = await providers.enrichIp('8.8.8.8');
  expect(enriched).toMatchObject({ otx: null, shodan: { portExposure: 1 }, geo: { sourceCountry: 'France' } });
  expect(providers.getProviderHealthLabel('otx')).toBe('offline');
  expect(providers.getProviderHealthLabel('shodan')).toBe('enabled');
});

it('separates the local safety cap from provider quota headers and discards secrets', async () => {
  const p = createThreatProviders({ abuseKey: 'private', usageFile: null });
  vi.stubGlobal('fetch', vi.fn(async () => new Response('{"data":[{}]}', { headers: {
    'X-RateLimit-Limit': '5', 'X-RateLimit-Remaining': '2', 'X-RateLimit-Reset': '2051222400',
    'X-Secret': 'private',
  } })));
  await p.fetchAbuseBlacklist();
  expect(p.quotaSnapshot().abuseipdb).toMatchObject({ limit: 5, remaining: 2, localLimit: 4 });
  expect(JSON.stringify(p.quotaSnapshot())).not.toContain('private');
  expect(p.usageSnapshot().abuseipdb).toBe(1);
});

it('coalesces account checks, handles a zero balance and keeps account details private', async () => {
  const p = createThreatProviders({ shodanKey: 'private', ipinfoKey: 'private', usageFile: null });
  vi.stubGlobal('fetch', vi.fn(async url => Response.json(url.includes('ipinfo')
    ? { email: 'private', requests: { month: 8, limit: 100, remaining: 92 } }
    : { query_credits: 0, usage_limits: { query_credits: 0 } })));
  await Promise.all([p.refreshQuotas(), p.refreshQuotas()]);
  await p.refreshQuotas();
  expect(fetch).toHaveBeenCalledTimes(2);
  expect(p.quotaSnapshot().ipinfo).toMatchObject({ limit: 100, remaining: 92 });
  expect(p.quotaSnapshot().shodan).toMatchObject({ limit: 0, remaining: 0 });
  expect(JSON.stringify(p.quotaSnapshot())).not.toContain('private');
});

it('isolates account lookup failures and rejects invalid remaining counts', async () => {
  const p = createThreatProviders({ shodanKey: 'key', ipinfoKey: 'key', usageFile: null });
  vi.stubGlobal('fetch', vi.fn(async url => {
    if (url.includes('ipinfo')) throw new Error('network failure');
    return Response.json({ query_credits: 25, usage_limits: { query_credits: 5 } });
  }));
  await p.refreshQuotas();
  expect(p.quotaSnapshot().ipinfo.unavailable).toBe(true);
  expect(p.quotaSnapshot().shodan.unavailable).toBe(true);
});
