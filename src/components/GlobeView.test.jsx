// @vitest-environment jsdom
import React from 'react';
import { act, cleanup, render } from '@testing-library/react';
import { afterEach, expect, it, vi } from 'vitest';
import { THEMES } from '../lib/palette';
import GlobeView from './GlobeView';

const { globe, controls } = vi.hoisted(() => {
  const controls = { addEventListener() {}, removeEventListener() {} };
  const globe = new Proxy({
    globeMaterial: material => material ? globe : { color: { set() {} } },
    controls: () => controls, renderer: () => null, getGlobeRadius: () => 100,
    scene: () => ({ add() {} }),
  }, {
    get(target, key) {
      if (!(key in target)) target[key] = vi.fn(() => globe);
      return target[key];
    },
  });
  return { globe, controls };
});

vi.mock('globe.gl', () => ({ default: () => () => globe }));
afterEach(() => { cleanup(); vi.unstubAllGlobals(); });

it('restyles hover without rebuilding layers and responds to motion changes', () => {
  const media = Object.assign(new EventTarget(), { matches: false });
  vi.stubGlobal('matchMedia', () => media);
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
  vi.stubGlobal('fetch', () => new Promise(() => {}));
  const attacks = [{ id: 'one', sourceLat: 10, sourceLng: 20, targetLat: 15, targetLng: 25 }];
  const props = { attacks, colors: THEMES.dark };
  const { rerender } = render(<GlobeView {...props} />);
  expect(controls.autoRotate).toBe(true);
  const layers = globe.arcsData.mock.lastCall[0];
  expect(layers.map(route => route.layer)).toEqual(['outline', 'line', 'pulse']);
  expect(globe.showAtmosphere).toHaveBeenCalledWith(false);
  const arcColor = globe.arcColor.mock.lastCall[0];
  expect(arcColor(layers[0])).toMatch(/^rgba\(15,16,18,/);
  expect(arcColor(layers[1])).toBe(THEMES.dark.low);
  expect(layers.every(route => route.id === 'one')).toBe(true);
  vi.clearAllMocks();
  rerender(<GlobeView {...props} hoveredId="one" />);
  expect(globe.arcsData).not.toHaveBeenCalled();
  expect(globe.arcStroke).not.toHaveBeenCalled();
  expect(globe.ringsData).not.toHaveBeenCalled();
  expect(globe.pointsData).not.toHaveBeenCalled();
  act(() => { media.matches = true; media.dispatchEvent(new Event('change')); });
  expect(controls.autoRotate).toBe(false);
  expect(globe.arcDashAnimateTime).toHaveBeenLastCalledWith(0);
  expect(globe.ringsData).toHaveBeenLastCalledWith([]);
  expect(globe.arcsData.mock.lastCall[0].map(route => route.layer)).toEqual(['outline', 'line']);
});
