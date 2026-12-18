// @vitest-environment jsdom
import { cleanup, render, screen } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { ObservationsTimeline } from './Analytics';
import { THEMES } from '../lib/palette';

const { chartModuleLoaded } = vi.hoisted(() => ({ chartModuleLoaded: vi.fn() }));

vi.mock('./AnalyticsCharts', () => {
  chartModuleLoaded();
  return { ObservationBars: () => <p>Observation bars</p> };
});

afterEach(cleanup);

it('loads the chart as soon as observations arrive, before the display clock ticks', async () => {
  const { rerender } = render(<ObservationsTimeline observations={[]} colors={THEMES.light} />);
  expect(screen.getByText('No observations yet')).toBeTruthy();
  expect(chartModuleLoaded).not.toHaveBeenCalled();

  const observations = [{ classification: 'SCAN', timestamp: Date.now() + 100 }];
  rerender(<ObservationsTimeline observations={observations} colors={THEMES.light} />);
  expect(await screen.findByText('Observation bars')).toBeTruthy();
  expect(chartModuleLoaded).toHaveBeenCalledOnce();
});
