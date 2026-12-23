import { expect, it, afterEach, afterAll } from 'vitest';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { createLocalGeminiAccess } from './local-gemini';

const directory = mkdtempSync(join(tmpdir(), 'globe-local-'));
const path = join(directory, 'requests.json');
afterEach(() => rmSync(path, { force: true }));
afterAll(() => rmSync(directory, { recursive: true, force: true }));
const request = (overrides = {}) => ({
  socket: { remoteAddress: '127.0.0.1' },
  method: 'POST', path: '/api/analyze',
  get: key => ({ host: '127.0.0.1:4878', origin: 'http://127.0.0.1:4878',
    'sec-fetch-site': 'same-origin', 'x-ai-provider': 'gemini',
    ...overrides })[key.toLowerCase()],
});

it('allows local dashboard actions, never polling, cross-site requests or other hosts', () => {
  const access = createLocalGeminiAccess(path);
  expect(access.authorized(request())).toBe(true);
  expect(access.authorized({ ...request(), path: '/api/report' })).toBe(true);
  expect(access.authorized({ ...request({ origin: undefined }), method: 'GET', path: '/api/ai/health' })).toBe(true);
  expect(access.authorized({ ...request(), path: '/api/threats' })).toBe(false);
  expect(access.authorized({ ...request(), socket: { remoteAddress: '192.0.2.1' } })).toBe(false);
  for (const headers of [{ origin: undefined }, { origin: 'https://other.test' },
    { host: 'other.test:4878' }, { 'sec-fetch-site': 'cross-site' }, { 'x-ai-provider': undefined }]) {
    expect(access.authorized(request(headers))).toBe(false);
  }
});

it('shares the rolling cap between analyses and reports, including after restart', () => {
  let now = Date.now();
  const start = () => createLocalGeminiAccess(path, () => now);
  const access = start();
  expect(() => access.reserve('report', 'openai')).toThrow();
  for (let minute = 0; minute < 4; minute++) {
    for (let i = 0; i < 5; i++) access.reserve(i % 2 ? 'classify' : 'report', 'gemini');
    expect(() => start().reserve('report', 'gemini')).toThrow('throttled');
    now += 61_000;
  }
  expect(start().limits.dayRequests).toHaveLength(20);
  expect(() => start().reserve('classify', 'gemini')).toThrow('throttled');
  now += 86_400_000;
  expect(start().limits.dayRequests).toHaveLength(0);
});

it('fails closed if the local counter is damaged', () => {
  writeFileSync(path, 'bad');
  expect(() => createLocalGeminiAccess(path)).toThrow('ai_budget_unavailable');
});
