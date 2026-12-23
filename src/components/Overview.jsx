import React, { useMemo } from 'react';
import ProviderUsage from './ProviderUsage';
import { Button, EmptyState, Section, Stat } from './ui';
import { AiProviderSelect } from './Header';
import { cn } from '../lib/utils';
import { CLASS_META, CLASS_ORDER, SEVERITY_BG } from '../lib/palette';

const aiState = (health, aiHealth, provider) => {
  if (provider === 'off') return { label: 'Disabled' };
  if (aiHealth?.authorized === false) return { label: 'Token required' };
  if (aiHealth?.budgetConfigured === false) return { label: 'Budget unavailable', issue: 'text-crit' };
  if (!aiHealth && (health?.quotas?.gemini?.configured || health?.quotas?.openai?.configured)) {
    return { label: 'Checking' };
  }
  const enabled = typeof aiHealth?.aiEnabled === 'boolean' ? aiHealth.aiEnabled : health?.ai?.enabled;
  if (enabled === undefined) return { label: 'Checking' };
  return enabled ? { label: 'Ready' } : { label: 'No API key', issue: 'text-high' };
};

const ConditionScale = ({ level }) => (
  <ol className="mt-2 grid grid-cols-4 gap-0.5" aria-label={`Threat condition: ${level.severity}, ${level.rank + 1} of 4`}>
    {[...CLASS_ORDER].reverse().map((key) => {
      const step = CLASS_META[key];
      const current = step.rank === level.rank;
      return (
        <li key={key} aria-current={current ? 'step' : undefined}>
          <span className="flex h-2.5 items-end" aria-hidden="true">
            <span className={cn('block w-full transition-[height] duration-300', SEVERITY_BG[step.tone], current ? 'h-2.5' : 'h-1')} />
          </span>
          <span className={cn('mt-1.5 block text-[11.5px]', current ? 'font-semibold text-ink' : 'text-ink-mute')}>{step.severity}</span>
        </li>
      );
    })}
  </ol>
);

const Overview = ({ filtered, threats, health, aiHealth, provider, onProviderChange, hasAiToken, onAiTokenChange, status }) => {
  const summary = useMemo(() => {
    const originCounts = new Map();
    let scoreSum = 0;
    let critical = 0;
    let top = null;
    threats.forEach((threat) => {
      const meta = CLASS_META[String(threat.classification).toUpperCase()] || CLASS_META.LOW;
      if (!top || meta.rank > top.rank) top = meta;
      if (meta.key === 'DDOS') critical += 1;
      scoreSum += threat.score || 0;
      originCounts.set(threat.origin.country, (originCounts.get(threat.origin.country) || 0) + 1);
    });
    const origins = [...originCounts.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5);
    return { top, critical, total: threats.length, average: threats.length ? Math.round(scoreSum / threats.length) : 0, origins };
  }, [threats]);

  const ai = aiState(health, aiHealth, provider);
  const aiModel = aiHealth?.model && aiHealth.model !== 'none' ? aiHealth.model : null;
  const usageTotal = health?.usage ? Object.values(health.usage).reduce((a, b) => a + b, 0) : null;
  const maxOrigin = summary.origins[0]?.[1] || 1;
  const level = summary.top;

  return (
    <div className="flex min-h-0 flex-col gap-3">
      <section aria-labelledby="condition-heading">
        <p className="text-xs font-medium text-ink-soft">Threat condition</p>
        {level ? (
          <>
            <h2 id="condition-heading" className={cn('condensed mt-0.5 text-[31px] leading-[0.95] font-extrabold tracking-[-0.015em]', level.rank === 3 ? 'text-crit' : 'text-ink')}>
              {level.severity}
            </h2>
            <ConditionScale level={level} />
            <dl className="mt-2 grid grid-cols-[1fr_1fr_1.2fr] divide-x divide-rule border-t border-rule pt-2 [&>div]:pl-2 [&>div:first-child]:pl-0">
              <Stat label="Active" value={summary.total} />
              <Stat label="Critical" value={summary.critical} emphasis={summary.critical > 0} />
              <Stat label="Mean score" value={summary.average} />
            </dl>
          </>
        ) : (
          <>
            <h2 id="condition-heading" className="sr-only">Threat condition</h2>
            <EmptyState title={filtered ? 'No matches' : status === 'offline' ? 'No data' : 'Waiting for data'} className="py-3">
              {filtered ? 'Choose another severity in the feed.' : status === 'offline' ? 'The API is unreachable.' : 'The first results arrive shortly.'}
            </EmptyState>
          </>
        )}
      </section>

      <ProviderUsage health={health} aiHealth={aiHealth} />

      <Section title="Top origins" action={<span className="text-xs text-ink-mute">Sources</span>}>
        {summary.origins.length > 0 ? (
          <ol className="space-y-1">
            {summary.origins.map(([country, count]) => (
              <li key={country} className="grid grid-cols-[minmax(0,7.5rem)_minmax(0,1fr)_2ch] items-center gap-3 text-[13.5px]">
                <span className="truncate text-ink">{country}</span>
                <span className="h-1.5 rounded-full bg-ink-soft transition-[width] duration-300" style={{ width: `${(count / maxOrigin) * 100}%` }} aria-hidden="true" />
                <span className="text-right tabular text-ink">{count}</span>
              </li>
            ))}
          </ol>
        ) : (
          <p className="py-1 text-[13px] text-ink-mute">No origins to rank yet.</p>
        )}
      </Section>

      <Section title="AI access" action={<span className={cn('text-xs', ai.issue || 'text-ink-soft')}>{ai.label}</span>}>
        <p className="text-xs text-ink-soft">{aiModel || 'Rule engine only'}</p>
        <AiProviderSelect mobile manualOnly={aiHealth?.manualOnly} provider={provider} onProviderChange={onProviderChange} />
        {aiHealth?.manualOnly ? (
          <p className="mt-2 text-xs leading-5 text-ink-mute">
            Gemini runs only when you choose Run AI analysis or Generate summary. The IP address stays local during AI analysis.
          </p>
        ) : (
          <details className="mt-2 border-t border-rule pt-3 text-[13px]" open={hasAiToken}>
            <summary className="cursor-pointer font-medium">Operator token</summary>
            <form method="post" className="mt-2 space-y-2 border-t border-rule pt-3" onSubmit={(event) => {
              event.preventDefault();
              const form = event.currentTarget;
              onAiTokenChange(String(new FormData(form).get('aiToken') || '').trim());
              form.reset();
            }}>
              <label className="block text-[13px] text-ink">
                AI access token
                <input name="aiToken" type="password" autoComplete="off" required maxLength={128} className="mt-1 w-full border border-rule bg-paper px-2 py-1.5" />
              </label>
              <div className="flex gap-2">
                <Button type="submit">Use token</Button>
                {hasAiToken && <Button onClick={() => onAiTokenChange('')}>Clear token</Button>}
              </div>
            </form>
          </details>
        )}

        {health && (usageTotal !== null || health.cacheAge) && (
          <p className="mt-2 border-t border-rule pt-2 text-xs text-ink-mute tabular">
            {usageTotal !== null && `${usageTotal} successful feed calls today.`}
            {health.cacheAge ? ` Cache is ${Math.round(health.cacheAge / 1000)}s old.` : ''}
          </p>
        )}
      </Section>
    </div>
  );
};

export default Overview;
