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
