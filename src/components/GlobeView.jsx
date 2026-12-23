import React, { useEffect, useMemo, useRef, useState } from 'react';
import Globe from 'globe.gl';
import { createEarth } from '../lib/earth-material';
import { feature } from 'topojson-client';
import { classColor, classMeta, withAlpha } from '../lib/palette';

import { createAtlas } from '../lib/globe-atlas';
import { useMediaQuery } from '../hooks/useMediaQuery';
import { MinusIcon, PlusIcon, ArrowCounterClockwiseIcon, PauseIcon, PlayIcon } from '@phosphor-icons/react';
import { IconButton } from './ui';

const HOME = { lat: 22, lng: 10, altitude: 1.98 };
const SIM_REVEAL_STEP_MS = 140;
const COUNTRIES_URL = '/textures/countries-110m.json';

const escapeHtml = (value) => String(value ?? '')
  .replace(/&/g, '&amp;')
  .replace(/</g, '&lt;')
  .replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;')
  .replace(/'/g, '&#39;');

const isFiniteNum = (value) => typeof value === 'number' && Number.isFinite(value);

const hashToUnit = (value) => {
  let hash = 0;
  const input = String(value || 'arc');
  for (let i = 0; i < input.length; i += 1) {
    hash = ((hash << 5) - hash) + input.charCodeAt(i);
    hash |= 0;
  }
  return Math.abs(hash % 1000) / 1000;
};

const arcTooltip = (arc, colors) => {
  const meta = classMeta(arc.classification);
  return `
    <div class="globe-tip">
      <div class="globe-tip__title">
        <span class="globe-tip__key" style="background:${classColor(arc.classification, colors)}"></span>
        ${escapeHtml(arc.sourceCountry)}
      </div>
      <div class="globe-tip__row"><span>Class</span><span>${escapeHtml(meta.label)}</span></div>
      <div class="globe-tip__row"><span>Score</span><span>${escapeHtml(Math.round(arc.score))} of 100</span></div>
      <div class="globe-tip__row"><span>Destination</span><span>${escapeHtml(arc.targetCountry)}</span></div>
      ${arc.sourceIp ? `<div class="globe-tip__row"><span>IP</span><span>${escapeHtml(arc.sourceIp)}</span></div>` : ''}
      <div class="globe-tip__hint">Select the route for its full report</div>
    </div>`;
};

const GlobeView = ({
  attacks: arcs,
  currentStep,
  highlightedCountries,
  colors,
  isPlaying,
  onAttackClick,
  onHoverAttack,
  selectedId,
  hoveredId,
}) => {
  const reduced = useMediaQuery('(prefers-reduced-motion: reduce)');
  const [rotating, setRotating] = useState(true);
  const [country, setCountry] = useState(null);
  const containerRef = useRef(null);
  const globeRef = useRef(null);
  const earthRef = useRef(null);
  const [textureFailed, setTextureFailed] = useState(false);
  const interaction = useRef({ hovering: false, dragging: false });
  const latest = useRef({ isPlaying, currentStep, onAttackClick, onHoverAttack, colors, reduced, rotating, selectedId });
  const [phase, setPhase] = useState('loading');
  const [countries, setCountries] = useState([]);
  const [mapFailed, setMapFailed] = useState(false);
  const [reveal, setReveal] = useState({ stepId: null, count: null });

  useEffect(() => {
    latest.current = { isPlaying, currentStep, onAttackClick, onHoverAttack, colors, reduced, rotating, selectedId };
  });

  // The feeds cannot observe victims, so live arcs all converge on one monitoring node.
  const monitoringNode = useMemo(() => {
    if (currentStep || arcs.length === 0) return null;
    return { lat: arcs[0].targetLat, lng: arcs[0].targetLng };
  }, [arcs, currentStep]);

  const applyRotation = () => {
    const globe = globeRef.current;
    if (!globe) return;
    const { isPlaying: playing, currentStep: step } = latest.current;
    const { hovering, dragging } = interaction.current;
    globe.controls().autoRotate = !latest.current.reduced && !hovering && !dragging
      && (step ? Boolean(playing) : latest.current.rotating && !latest.current.selectedId);
  };

  // ── Globe lifecycle ──
  useEffect(() => {
    const container = containerRef.current;
    if (!container) return undefined;

    let globe;
    const earth = createEarth(() => setTextureFailed(true));
    earthRef.current = earth;
    let previous = performance.now();
    earth.onBeforeRender = () => {
      const now = performance.now();
      if (!latest.current.reduced && globe.controls().autoRotate) {
        earth.uniforms.drift.value = (earth.uniforms.drift.value + Math.min(100, now - previous) * 0.00000038) % 1;
      }
      previous = now;
    };
    try {
      globe = Globe({ animateIn: false })(container)
        .backgroundColor('rgba(0,0,0,0)')
        .showAtmosphere(false)
        .showGraticules(false)
        .globeMaterial(earth)
        .width(container.clientWidth || 600)
        .height(container.clientHeight || 600);
    } catch {
      earth.dispose();
      earthRef.current = null;
      // eslint-disable-next-line react-hooks/set-state-in-effect -- WebGL init is an external system; report its failure
      setPhase('unsupported');
      return undefined;
    }

    const renderer = globe.renderer?.();
    renderer?.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));

    const controls = globe.controls();
    controls.autoRotateSpeed = 0.25;
    controls.enableDamping = true;
    controls.dampingFactor = 0.08;
    controls.minDistance = 180;
    controls.maxDistance = 520;

    const onStart = () => {
      interaction.current.dragging = true;
      interaction.current.hovering = false;
      setCountry(null);
      applyRotation();
    };
    const onEnd = () => { interaction.current.dragging = false; applyRotation(); };
    controls.addEventListener('start', onStart);
    controls.addEventListener('end', onEnd);

    globeRef.current = globe;
    applyRotation();
    setPhase('ready');

    const observer = new ResizeObserver(([entry]) => {
      const { width, height } = entry.contentRect;
      if (width > 0 && height > 0) globe.width(width).height(height);
    });
    observer.observe(container);
    const visibility = () => {
      if (document.hidden) globe.pauseAnimation();
      else globe.resumeAnimation();
    };
    document.addEventListener('visibilitychange', visibility);

    return () => {
      observer.disconnect();
      document.removeEventListener('visibilitychange', visibility);
      controls.removeEventListener('start', onStart);
      controls.removeEventListener('end', onEnd);
      globeRef.current = null;
      globe.pauseAnimation?.();
      earth.dispose();
      earthRef.current = null;
      renderer?.dispose?.();
      globe._destructor?.();
    };
  }, []);

  useEffect(applyRotation, [isPlaying, currentStep, reduced, rotating, selectedId]);

  // ── Country outlines (vendored locally) ──
  useEffect(() => {
    const controller = new AbortController();
    (async () => {
      try {
        const response = await fetch(COUNTRIES_URL, { signal: controller.signal });
        if (!response.ok) throw new Error(`HTTP ${response.status}`);
        const topo = await response.json();
        setCountries(feature(topo, topo.objects.countries).features || []);
        setMapFailed(false);
      } catch (err) {
        if (err?.name !== 'AbortError') setMapFailed(true);
      }
    })();
    return () => controller.abort();
  }, []);

  const atlas = useMemo(() => countries.length ? createAtlas(countries) : null, [countries]);
  const affected = useMemo(() => new Set((highlightedCountries || []).map(name => name.toLowerCase())), [highlightedCountries]);

  useEffect(() => {
    const earth = earthRef.current;
    if (!earth || !atlas) return;
    atlas.paint(colors, affected, textureFailed);
    earth.uniforms.boundaries.value = atlas.texture;
    earth.uniforms.hasAtlas.value = 1;
  }, [atlas, affected, colors, textureFailed]);

  useEffect(() => {
    const globe = globeRef.current;
    const container = containerRef.current;
    if (!atlas || !globe) return;
    let frame;
    const show = name => {
      setCountry(name);
      interaction.current.hovering = Boolean(name);
      applyRotation();
    };
    const move = event => {
      cancelAnimationFrame(frame);
      frame = requestAnimationFrame(() => {
        if (interaction.current.dragging || interaction.current.route) return;
        const rect = container.getBoundingClientRect();
        const coords = globe.toGlobeCoords(event.clientX - rect.left, event.clientY - rect.top);
        show(coords && atlas.pick(coords));
      });
    };
    const leave = () => { cancelAnimationFrame(frame); show(null); };
    container.addEventListener('pointermove', move);
    container.addEventListener('pointerleave', leave);
    return () => {
      cancelAnimationFrame(frame);
      container.removeEventListener('pointermove', move);
      container.removeEventListener('pointerleave', leave);
      atlas.texture.dispose();
    };
  }, [atlas]);

  const stepId = currentStep?.id ?? null;
  // Until this step's timers have run, show nothing; null means "reveal everything".
  const revealCount = reduced || !stepId ? null : reveal.stepId === stepId ? reveal.count : 0;
  useEffect(() => {
    if (!stepId || reduced || !arcs.length) return undefined;
    let count = 0;
    let timer;
    const advance = () => {
      count += 1;
      setReveal({ stepId, count });
      if (count < arcs.length) timer = setTimeout(advance, SIM_REVEAL_STEP_MS);
    };
    timer = setTimeout(advance, 250);
    return () => clearTimeout(timer);
  }, [stepId, arcs.length, reduced]);

  const visibleArcs = useMemo(() => revealCount === null ? arcs : arcs.slice(0, revealCount), [arcs, revealCount]);
  const activeId = hoveredId || selectedId || null;
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    const hover = arc => {
      interaction.current.route = Boolean(arc);
      interaction.current.hovering = Boolean(arc);
      if (arc) setCountry(null);
      applyRotation();
      latest.current.onHoverAttack?.(arc?.id ?? null);
    };

    const layers = reduced ? ['outline', 'line'] : ['outline', 'line', 'pulse'];
    const routes = layers.flatMap(layer => visibleArcs.map(arc => ({ ...arc, layer })));
    globe
      .arcsData(routes)
      .arcStartLat('sourceLat')
      .arcStartLng('sourceLng')
      .arcEndLat('targetLat')
      .arcEndLng('targetLng')
      .arcAltitude((arc) => 0.16 + hashToUnit(arc.id) * 0.08 + ((arc.intensity || 5) / 10) * 0.06)
      .arcStroke((arc) => {
        const width = 0.58 + (arc.score || 0) * 0.004;
        const weight = arc.layer === 'outline' ? 2.05 : arc.layer === 'pulse' ? 1.18 : 1;
        return width * weight;
      })
      .arcCurveResolution(48)
      .arcDashLength(arc => arc.layer === 'pulse' ? 0.065 : 1)
      .arcDashGap(arc => arc.layer === 'pulse' ? 0.935 : 0)
      .arcDashInitialGap(arc => arc.layer === 'pulse' ? hashToUnit(arc.id) : 0)
      .arcDashAnimateTime(reduced ? 0 : arc => arc.layer === 'pulse' ? 2600 + hashToUnit(arc.id) * 900 : 0)
      .arcsTransitionDuration(0)
      .arcLabel((arc) => arcTooltip(arc, colors))
      .onArcHover(hover)
      .onArcClick((arc) => {
        if (arc) latest.current.onAttackClick?.(arc);
      });

    const sourcePoints = visibleArcs.map((arc) => ({
      lat: arc.sourceLat,
      lng: arc.sourceLng,
      arc,
      color: classColor(arc.classification, colors),
      label: `<div class="globe-tip"><div class="globe-tip__title">${escapeHtml(arc.sourceCountry)}</div>${
        arc.sourceCity && arc.sourceCity !== 'Unknown' ? `<div class="globe-tip__row"><span>City</span><span>${escapeHtml(arc.sourceCity)}</span></div>` : ''
      }</div>`,
    }));
    const nodePoints = monitoringNode
      ? [{ lat: monitoringNode.lat, lng: monitoringNode.lng, color: colors.ink, size: 0.85, label: '<div class="globe-tip"><div class="globe-tip__title">Monitoring node</div><div class="globe-tip__hint">The feeds cannot see victims, so every route ends here.</div></div>' }]
      : [];

    globe
      .pointsData([...sourcePoints, ...nodePoints])
      .pointAltitude(0.012)
      .pointsMerge(false)
      .pointsTransitionDuration(0)
      .pointLabel('label')
      .onPointHover(point => hover(point?.arc))
      .onPointClick(point => { if (point?.arc) latest.current.onAttackClick?.(point.arc); });

    const ringTargets = currentStep
      ? visibleArcs.slice(-4).map((arc) => ({ lat: arc.targetLat, lng: arc.targetLng, color: classColor(arc.classification, colors) }))
      : monitoringNode ? [{ lat: monitoringNode.lat, lng: monitoringNode.lng, color: colors.ink }] : [];

    globe
      .ringsData(reduced ? [] : ringTargets)
      .ringColor((ring) => (t) => withAlpha(ring.color, Math.max(0, (1 - t) * 0.28)))
      .ringMaxRadius(currentStep ? 4 : 5)
      .ringPropagationSpeed(currentStep ? 2.2 : 1.4)
      .ringRepeatPeriod(currentStep ? 1400 : 2600);
  }, [visibleArcs, monitoringNode, currentStep, colors, reduced]);

  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;
    globe
      .arcColor((arc) => {
        const dimmed = activeId && arc.id !== activeId;
        const color = classColor(arc.classification, colors);
        if (dimmed) return withAlpha(color, arc.layer === 'line' ? 0.23 : 0.025);
        // A dark edge keeps the line distinct over clouds and desert.
        if (arc.layer === 'outline') return withAlpha('#0f1012', activeId ? 0.12 : 0.24);
        if (arc.layer === 'pulse') return '#dbd5c5';
        return color;
      })
      .pointRadius(point => point.arc ? (point.arc.id === activeId ? 1 : 0.67) : point.size)
      .pointColor(point => !point.arc || !activeId || point.arc.id === activeId
        ? point.color : withAlpha(point.color, 0.3));
  }, [activeId, colors]);

  // ── Labels: affected countries in a replay, the monitoring node when live ──
  useEffect(() => {
    const globe = globeRef.current;
    if (!globe) return;

    // globe.gl owns the outer element's transform, so the offset lives on an inner node.
    const element = (label) => {
      const el = document.createElement('div');
      const tag = document.createElement('div');
      tag.className = 'globe-label';
      tag.textContent = label.name;
      el.appendChild(tag);
      return el;
    };

    if (!currentStep?.affectedRegions?.length) {
      globe
        .htmlElementsData(monitoringNode ? [{ name: 'Monitoring node', ...monitoringNode }] : [])
        .htmlLat('lat')
        .htmlLng('lng')
        .htmlAltitude(0.02)
        .htmlElement(element);
      return;
    }

    const coords = new Map();
    (currentStep.arcs || []).forEach((arc) => {
      [[arc.targetCountry, arc.targetLat, arc.targetLng], [arc.sourceCountry, arc.sourceLat, arc.sourceLng]].forEach(([name, lat, lng]) => {
        if (!coords.has(name) && isFiniteNum(lat) && isFiniteNum(lng)) coords.set(name, { lat, lng });
      });
    });

    const labels = currentStep.affectedRegions
      .map((name) => (coords.has(name) ? { name, ...coords.get(name) } : null))
      .filter(Boolean)
      .slice(0, 6);

    globe
      .htmlElementsData(labels)
      .htmlLat('lat')
      .htmlLng('lng')
      .htmlAltitude(0.05)
      .htmlElement(element);
  }, [currentStep, monitoringNode, phase]);

  // ── Camera ──
  useEffect(() => {
    const globe = globeRef.current;
    const target = currentStep?.cameraTarget;
    if (!globe) return undefined;
    if (!target) {
      globe.pointOfView(HOME);
      return undefined;
    }
    const timer = setTimeout(() => {
      globe.pointOfView({ lat: target.lat, lng: target.lng, altitude: 1.8 }, reduced ? 0 : 1200);
    }, 200);
    return () => clearTimeout(timer);
  }, [currentStep, reduced]);

  const selected = !currentStep && arcs.find(item => item.id === selectedId);
  const { sourceLat, sourceLng } = selected || {};
  useEffect(() => {
    if (sourceLat == null) return;
    globeRef.current?.pointOfView({ lat: sourceLat, lng: sourceLng, altitude: HOME.altitude }, reduced ? 0 : 900);
  }, [sourceLat, sourceLng, reduced]);

  const zoom = delta => {
    const globe = globeRef.current;
    const { altitude } = globe.pointOfView();
    globe.pointOfView({ altitude: Math.min(4.2, Math.max(0.8, altitude + delta)) }, reduced ? 0 : 220);
  };

  return (
    <div className="relative h-full w-full overflow-hidden" style={{ containerType: 'size' }}>
      <div
        ref={containerRef}
        className="absolute inset-x-0 top-1/2 h-[min(93%,96cqw)] -translate-y-1/2"
        role="img"
        aria-hidden={phase !== 'ready'}
        aria-label={`Globe showing ${arcs.length} threat route${arcs.length === 1 ? '' : 's'}`}
      />

      {phase === 'ready' && (
        <div className="absolute right-2 bottom-12 flex flex-col rounded-[9px] border border-rule bg-sheet/95" role="group" aria-label="Globe controls">
          <IconButton label="Zoom in" onClick={() => zoom(-0.4)}><PlusIcon /></IconButton>
          <IconButton label="Zoom out" onClick={() => zoom(0.4)}><MinusIcon /></IconButton>
          <IconButton label="Reset globe view" onClick={() => globeRef.current.pointOfView(HOME, reduced ? 0 : 450)}><ArrowCounterClockwiseIcon /></IconButton>
          {!currentStep && !reduced && !selectedId && (
            <IconButton label={rotating ? 'Pause rotation' : 'Resume rotation'} onClick={() => setRotating(value => !value)}>
              {rotating ? <PauseIcon /> : <PlayIcon />}
            </IconButton>
          )}
        </div>
      )}
      {country && (
        <div className="pointer-events-none absolute left-3 top-16 rounded-md border border-rule bg-sheet px-2 py-1 text-xs">
          {country}{currentStep && (affected.has(country.toLowerCase()) ? ' · Affected' : ' · Not affected')}
        </div>
      )}

      {phase === 'loading' && (
        <div className="absolute inset-0 grid place-items-center text-[13px] text-ink-mute" role="status">
          Loading the globe
        </div>
      )}

      {phase === 'unsupported' && (
        <div className="absolute inset-0 grid place-items-center p-6 text-center" role="alert">
          <div className="max-w-sm border-t-2 border-ink pt-3 text-left">
            <p className="condensed text-lg font-bold text-ink">3D view unavailable</p>
            <p className="mt-1 text-sm text-ink-soft">
              This browser could not start WebGL. The threat feed and charts still work.
            </p>
          </div>
        </div>
      )}

      {mapFailed && phase === 'ready' && (
        <p className="absolute top-14 left-1/2 -translate-x-1/2 bg-wash px-3 py-1 text-xs text-ink-soft" role="status">
          Country outlines could not be loaded
        </p>
      )}
    </div>
  );
};

export default GlobeView;
