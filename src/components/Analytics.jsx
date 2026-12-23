import React, { Component, Suspense, lazy, useMemo } from 'react';
import { EmptyState, Section, Swatch } from './ui';
import { useNow } from '../hooks/useNow';
import { CLASS_META, CLASS_ORDER } from '../lib/palette';
import { cn } from '../lib/utils';

const BUCKET_MS = 30 * 1000;
const BUCKET_COUNT = 20;

const ObservationBars = lazy(() => import('./AnalyticsCharts').then(({ ObservationBars }) => ({ default: ObservationBars })));
const PhaseBars = lazy(() => import('./AnalyticsCharts').then(({ PhaseBars }) => ({ default: PhaseBars })));

class ChartBoundary extends Component {
  state = { failed: false };

  static getDerivedStateFromError() {
    return { failed: true };
  }

  render() {
    return this.state.failed
      ? <p role="status" className="py-2 text-sm text-ink-mute">Chart unavailable.</p>
      : this.props.children;
  }
}

const Legend = () => (
  <ul className="flex flex-wrap items-center gap-x-3 gap-y-1" aria-label="Severity key">
    {[...CLASS_ORDER].reverse().map((key) => (
      <li key={key} className="inline-flex items-center gap-1.5 text-[11.5px] text-ink-soft">
        <Swatch classification={key} />
        {CLASS_META[key].severity}
      </li>
    ))}
  </ul>
);

export const ObservationsTimeline = ({ observations, colors, sample, className }) => {
  const now = useNow(15000);
  const data = useMemo(() => {
    const buckets = Array.from({ length: BUCKET_COUNT }, (_, index) => {
      const minutesAgo = ((BUCKET_COUNT - 1 - index) * BUCKET_MS) / 60000;
      return {
        label: index === BUCKET_COUNT - 1 ? 'Now' : `${minutesAgo % 1 === 0 ? minutesAgo : minutesAgo.toFixed(1)} min ago`,
        tick: index === BUCKET_COUNT - 1 ? 'now' : `-${Math.round(minutesAgo)}m`,
        DDOS: 0, MALWARE: 0, SCAN: 0, LOW: 0,
      };
    });
    observations.forEach((observation) => {
      const age = Math.max(0, now - observation.timestamp);
      const index = BUCKET_COUNT - 1 - Math.floor(age / BUCKET_MS);
      const key = String(observation.classification).toUpperCase();
      if (index >= 0 && index < BUCKET_COUNT && key in buckets[index]) buckets[index][key] += 1;
    });
    return buckets;
  }, [observations, now]);

  const total = data.reduce((sum, bucket) => sum + bucket.DDOS + bucket.MALWARE + bucket.SCAN + bucket.LOW, 0);

  return (
    <Section
      title="Live observations · 10 min"
      action={<Legend />}
      className={cn('flex flex-col', className)}
      bodyClassName="min-h-[72px] flex-1"
    >
      {total === 0 ? (
        <EmptyState title="No observations yet" className="h-full justify-center py-0">{sample ? 'Sample IPs are excluded from live history.' : 'Results appear here as threats are refreshed.'}</EmptyState>
      ) : (
        <ChartBoundary>
          <div role="img" aria-label={`${total} threat observations in the last 10 minutes, stacked by severity`} className="h-full">
            <Suspense fallback={null}>
              <ObservationBars data={data} colors={colors} />
            </Suspense>
          </div>
        </ChartBoundary>
      )}
    </Section>
  );
};

export const ClassMix = ({ threats, className }) => {
  const counts = useMemo(() => {
    const result = { DDOS: 0, MALWARE: 0, SCAN: 0, LOW: 0 };
    threats.forEach((threat) => {
      const key = String(threat.classification).toUpperCase();
      if (key in result) result[key] += 1;
    });
    return result;
  }, [threats]);
  const total = threats.length;

  return (
    <Section title="Severity mix" className={className}>
      {total === 0 ? (
        <p className="py-1 text-[13px] text-ink-mute">No active threats.</p>
      ) : (
        <>
          <div
            className="flex h-3 gap-0.5"
            role="img"
            aria-label={CLASS_ORDER.map((key) => `${CLASS_META[key].label} ${counts[key]}`).join(', ')}
          >
            {CLASS_ORDER.map((key) => counts[key] > 0 && (
              <Swatch key={key} classification={key} className="h-full transition-[width] duration-300" style={{ width: `${(counts[key] / total) * 100}%` }} />
            ))}
          </div>
          <dl className="mt-2 space-y-1">
            {CLASS_ORDER.map((key) => (
              <div key={key} className="flex items-baseline justify-between text-[13px]">
                <dt className="flex items-center gap-2 text-ink-soft">
                  <Swatch classification={key} />
                  {CLASS_META[key].label}
                </dt>
                <dd className="tabular text-ink">
                  {counts[key]}
                  <span className="ml-2 inline-block w-9 text-right text-ink-mute">{Math.round((counts[key] / total) * 100)}%</span>
                </dd>
              </div>
            ))}
          </dl>
        </>
      )}
    </Section>
  );
};

export const PhaseIntensity = ({ steps, stepIndex, onSelect, colors, className }) => {
  const data = useMemo(() => steps.map((step, index) => {
    const arcs = step.arcs || [];
    const mean = arcs.length ? arcs.reduce((sum, arc) => sum + (arc.score || 0), 0) / arcs.length : 0;
    return { index, title: step.title, score: Math.round(mean) };
  }), [steps]);

  return (
    <Section title="Mean threat score by phase" className={className} bodyClassName="h-[calc(100%-42px)] min-h-[72px]">
      <ChartBoundary>
        <div role="img" aria-label="Average simulated threat score for each scenario phase; select a bar to jump to that phase" className="h-full">
          <Suspense fallback={null}>
            <PhaseBars data={data} stepIndex={stepIndex} onSelect={onSelect} colors={colors} />
          </Suspense>
        </div>
      </ChartBoundary>
    </Section>
  );
};
