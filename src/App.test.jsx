// @vitest-environment jsdom
import React from 'react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import { cleanup, fireEvent, render, screen, within, waitFor } from '@testing-library/react';
import App from './App';
import { normalizeAttackBatch } from './lib/threat-normalize';

const feed = vi.hoisted(() => ({ status: 'live', history: [], meta: {} }));
vi.mock('./hooks/useThreatFeed', () => ({ useThreatFeed: () => feed }));
vi.mock('./components/AnalyticsCharts', () => ({ PhaseBars: () => null }));
vi.mock('./components/GlobeView', () => ({
  default: ({ attacks, selectedId, onAttackClick }) => (
    <button data-testid="map" data-selected={selectedId} onClick={() => onAttackClick(attacks[0])}>
      {attacks.map(a => a.id).join(',')}
    </button>
  ),
}));

beforeEach(() => {
  vi.stubGlobal('matchMedia', query => ({
    matches: query.includes('min-width'), addEventListener() {}, removeEventListener() {},
  }));
  feed.attacks = normalizeAttackBatch(Array.from({ length: 24 }, (_, i) => ({
    sourceIp: '192.0.2.' + (i + 1), sourceCountry: 'Origin ' + (i + 1), score: 99 - i * 4,
    classification: i < 6 ? 'DDOS' : 'LOW', sourceLat: 10, sourceLng: i, targetLat: 51, targetLng: 0,
  })));
  feed.meta = {};
  feed.health = null;
  feed.aiHealth = null;
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it('pins lower ranked selections and previews within the 12-route budget', async () => {
  render(<App />);
  const globe = await screen.findByTestId('map');
  const ids = () => globe.textContent.split(',');
  expect(ids()).toHaveLength(12);
  expect(screen.getByText(/12 routes on the globe/)).toBeTruthy();
  fireEvent.click(screen.getByRole('button', { name: /Origin 24/ }));
  fireEvent.mouseEnter(screen.getByRole('button', { name: /Origin 23/ }));
  expect(ids()).toHaveLength(12);
  expect(ids()).toEqual(expect.arrayContaining(['ip:192.0.2.24', 'ip:192.0.2.23']));
});

it('clears excluded selections and hover on keyboard filter changes', async () => {
  render(<App />);
  const globe = await screen.findByTestId('map');
  fireEvent.click(screen.getByRole('button', { name: /Origin 24/ }));
  const all = screen.getByRole('radio', { name: /^All/ });
  fireEvent.keyDown(all, { key: 'ArrowRight' });
  expect(document.activeElement.textContent).toContain('Critical');
  expect(globe.textContent.split(',')).toHaveLength(6);
  expect(globe.hasAttribute('data-selected')).toBe(false);
  fireEvent.click(all);
  expect(screen.queryByText('Open report')).toBeNull();
});

it('refreshes the same report and dismisses it when the data source changes', async () => {
  const { rerender } = render(<App />);
  fireEvent.click(await screen.findByTestId('map'));
  expect(screen.getByRole('dialog').textContent).toContain('Origin 1');
  feed.attacks = feed.attacks.map(a => ({ ...a, sourceCountry: 'Updated' }));
  rerender(<App />);
  expect(screen.getByRole('dialog').textContent).toContain('Updated');
  feed.meta = { degraded: true };
  feed.attacks = feed.attacks.map(a => ({ ...a, sample: true }));
  rerender(<App />);
  await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
  fireEvent.click(screen.getByTestId('map'));
  expect(within(screen.getByRole('dialog')).queryByText('Generate summary')).toBeNull();
});

it('keeps collapse controls reachable and exposes replay reports from the keyboard', async () => {
  render(<App />);
  await screen.findByTestId('map');
  for (const panel of ['overview', 'threat feed', 'charts']) {
    const toggle = screen.getByLabelText('Collapse ' + panel);
    fireEvent.click(toggle);
    expect(toggle.getAttribute('aria-expanded')).toBe('false');
    expect(document.getElementById(toggle.getAttribute('aria-controls')).hidden).toBe(true);
    fireEvent.click(toggle);
  }
  fireEvent.click(screen.getByRole('radio', { name: 'Simulation' }));
  fireEvent.click(screen.getByText('Play'));
  fireEvent.click(screen.getAllByRole('button', { name: /Route report/ })[0]);
  expect(screen.getByText('Play')).toBeTruthy();
  expect(within(screen.getByRole('dialog')).getByText('Simulated')).toBeTruthy();
  expect(screen.queryByText('Generate summary')).toBeNull();
});

it('renders all provider quotas, distinguishing local calls, missing limits and zero credits', async () => {
  feed.health = {
    providers: { shodan: 'unauthorized', ipinfo: 'enabled', otx: 'enabled_public' },
    usage: { ipinfo: 2, shodan: 0, otx: 5 },
    quotas: { ipinfo: { remaining: 92, limit: 100 }, shodan: { remaining: 0, limit: 0 } },
  };
  render(<App />);
  await screen.findByTestId('map');
  const panel = within(screen.getByRole('region', { name: 'API usage' }));
  for (const name of ['IPinfo', 'OTX', 'Shodan', 'AbuseIPDB', 'Gemini', 'OpenAI', 'Upstash'])
    expect(panel.getByText(name)).toBeTruthy();
  expect(panel.getByText(/92 left/)).toBeTruthy();
  expect(panel.getByText(/0 credits/)).toBeTruthy();
  expect(panel.getByText(/Access denied/)).toBeTruthy();
});

it('shows the on-demand Gemini controls without a token prompt for a local preview', async () => {
  feed.aiHealth = {
    manualOnly: true, model: 'gemini-3.5-flash-lite', provider: 'gemini',
    authorized: true, budgetConfigured: true, aiEnabled: true,
  };
  render(<App />);
  await screen.findByTestId('map');
  expect(screen.getByText('gemini-3.5-flash-lite')).toBeTruthy();
  expect(screen.getByText(/Gemini runs only/)).toBeTruthy();
  expect(screen.queryByText('Operator token')).toBeNull();
  expect(screen.queryByRole('option', { name: 'OpenAI' })).toBeNull();
  expect(screen.getByRole('combobox', { name: 'AI on demand' }).value).toBe('gemini');
});
