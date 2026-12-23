import React from 'react';
import { useNow } from '../hooks/useNow';

const formatAge = (ms) => {
  const seconds = Math.max(0, Math.round(ms / 1000));
  if (seconds < 5) return 'just now';
  if (seconds < 60) return `${seconds}s ago`;
  return `${Math.round(seconds / 60)}m ago`;
};

const StatusBar = ({ mode, status, lastUpdated, meta, count, health }) => {
  const now = useNow();
  const live = mode === 'live';

  const stats = live && health?.threatFeed;
  const counters = stats && [
    ['Refreshes', stats.refreshes], ['Cache hits', stats.freshHits],
    ['Stale replies', stats.staleHits], ['Failures', stats.failures], ['Timeouts', stats.timeouts],
  ];

  let note = 'Synthetic replay of a historical incident.';
  if (live) {
    const age = lastUpdated === null ? null : formatAge(now - lastUpdated);
    if (status === 'offline') note = age ? `Feed unavailable. Last updated ${age}.` : 'Feed unavailable.';
    else if (status === 'stale') note = age ? `Saved feed from ${age}.` : 'Showing saved data.';
    else {
      note = age ? `Updated ${age}.` : 'Waiting for the first refresh.';
      if (meta.cached) note += ' Served from cache.';
    }
  }

  return (
    <footer className="hidden h-8 shrink-0 items-center justify-between gap-4 border-t border-rule px-5 text-xs text-ink-mute md:flex">
      <p className="truncate">{note}</p>
      {stats && (
        <dl className="hidden items-center gap-5 lg:flex" aria-label="Feed totals since server start">
          {counters.map(([label, value]) => (
            <div key={label} className="flex items-baseline gap-1.5">
              <dt>{label}</dt><dd className="font-mono text-ink">{value}</dd>
            </div>
          ))}
        </dl>
      )}
      <p className="shrink-0 tabular">{count} {count === 1 ? 'route' : 'routes'} on the globe</p>
    </footer>
  );
};

export default StatusBar;
