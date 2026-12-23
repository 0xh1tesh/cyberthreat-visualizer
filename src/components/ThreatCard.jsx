import React, { memo } from 'react';
import { CircleNotchIcon } from '@phosphor-icons/react';
import { Button, Swatch, Tag } from './ui';
import { cn } from '../lib/utils';
import { classMeta } from '../lib/palette';
import {
  getAiProviderLabel,
  getSignalDisplayMeta,
  getSignalValue,
  hasDegradedData,
  getDegradedDataTooltip,
} from '../lib/threat-normalize';

const timeFormat = { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false };

const SignalCell = ({ label, meta }) => (
  <div title={meta.tooltip || undefined} className="min-w-0">
    <dt className="text-[11.5px] text-ink-mute">{label}</dt>
    <dd className={cn('condensed text-xl font-semibold tabular', meta.faded ? 'text-ink-mute' : 'text-ink')}>{meta.text}</dd>
  </div>
);

const ThreatCard = ({
  threat,
  selected,
  hovered,
  analysis,
  onSelect,
  onHover,
  onReport,
  onAnalyze,
}) => {
  const meta = classMeta(threat.classification);
  const partial = !threat.synthetic && hasDegradedData(threat.sources) && threat.score >= 50;
  const loading = analysis?.status === 'loading';
  const coolingDown = Number(analysis?.cooldownUntil || 0) > 0;
  const canAnalyze = Boolean(onAnalyze && threat.origin.ip) && !threat.synthetic && threat.source !== 'SEED';
  const aiLabel = getAiProviderLabel(threat.ai);
  const abuse = getSignalDisplayMeta(threat.signals?.abuseScore, 'abuseipdb', threat.sources);
  const otx = getSignalDisplayMeta(threat.signals?.otxHits, 'otx', threat.sources);
  const ports = getSignalDisplayMeta(threat.signals?.portExposure, 'shodan', threat.sources);
  const city = threat.sourceCity && threat.sourceCity !== 'Unknown' ? threat.sourceCity : null;

  return (
    <li
      onMouseEnter={() => onHover(threat.id)}
      onMouseLeave={() => onHover(null)}
      onFocus={() => onHover(threat.id)}
      onBlur={() => onHover(null)}
      className={cn('transition-colors duration-150', selected ? 'bg-wash' : hovered && 'bg-wash/55')}
    >
      <button
        type="button"
        onClick={() => onSelect(threat.id)}
        aria-expanded={selected}
        className="feed-entry grid w-full grid-cols-[2.4rem_minmax(0,1fr)_auto] items-start gap-x-2 px-1 py-1.5 text-left"
      >
        <span className="condensed text-[21px] leading-8 font-medium tabular text-ink-soft">
          {getSignalValue(threat.score)}
        </span>
        <span className="min-w-0">
          <span className="block truncate text-[14.5px] leading-5 font-semibold text-ink">{threat.origin.country}</span>
          <span className="mt-0.5 flex min-w-0 items-baseline gap-2 text-xs text-ink-mute">
            <span className="truncate font-mono text-[11.5px] text-ink-soft">{threat.origin.ip || 'IP unavailable'}</span>
            {city && <span className="truncate">{city}</span>}
          </span>
        </span>
        <span className="flex flex-col items-end gap-1 pt-0.5">
          <span className="inline-flex items-center gap-1.5 text-[12.5px] text-ink">
            <Swatch classification={threat.classification} />
            {meta.label}
          </span>
          <time className="text-[11.5px] tabular text-ink-mute" dateTime={threat.timestamp.toISOString()}>
            {threat.timestamp.toLocaleTimeString([], timeFormat)}
          </time>
        </span>
        <span className="row-signals col-span-2 col-start-2">
          <span title={abuse.tooltip}>Abuse <b>{abuse.text}</b></span>
          <span title={otx.tooltip}>OTX <b>{otx.text}</b></span>
          <span title={ports.tooltip}>Ports <b>{ports.text}</b></span>
          {partial && <span className="text-high" title={getDegradedDataTooltip(threat.sources)}>Partial</span>}
        </span>
      </button>

      {(threat.synthetic || threat.source === 'SEED') && (
        <div className="-mt-1 flex flex-wrap gap-1.5 pr-2 pb-2.5 pl-2 sm:pl-12">
          {threat.synthetic && <Tag>Simulated</Tag>}
          {threat.source === 'SEED' && <Tag tone="alert" title="Fallback sample IP, not from the live blacklist">Sample</Tag>}
        </div>
      )}

      {selected && (
        <div className="feed-details space-y-3 pr-2 pb-3 pl-2 sm:pl-12">
          <dl className="grid grid-cols-3 divide-x divide-rule border-y border-rule py-2 [&>div]:px-3 [&>div:first-child]:pl-0">
            <SignalCell label="Abuse score" meta={abuse} />
            <SignalCell label="OTX hits" meta={otx} />
            <SignalCell label="Open ports" meta={ports} />
          </dl>

          <p className="text-[12.5px] leading-5 text-ink-soft">
            {threat.ai?.used
              ? <>Classified by {aiLabel || 'the AI model'} at {getSignalValue(threat.ai.confidence)}% confidence.{threat.ai.reason ? ` ${threat.ai.reason}` : ''}</>
              : 'Classified by the rule engine.'}
          </p>

          {analysis?.status === 'done' && analysis.result && (
            <p role="status" className="analysis-result text-[12.5px] leading-5 text-ink">
              <span className="font-semibold">
                Manual analysis: {classMeta(analysis.result.type).label}, {Math.round(analysis.result.confidence)}% ({analysis.result.provider})
              </span>
              {analysis.result.reasoning && <span className="block text-ink-soft">{analysis.result.reasoning}</span>}
            </p>
          )}
          {analysis?.status === 'error' && (
            <p role="alert" className="text-[12.5px] text-crit">{analysis.error}</p>
          )}

          <div className="flex flex-wrap gap-2">
            <Button variant="solid" onClick={() => onReport(threat)}>Open report</Button>
            {canAnalyze && (
              <Button onClick={() => onAnalyze(threat)} disabled={loading || coolingDown}>
                {loading && <CircleNotchIcon size={13} className="animate-spin" aria-hidden="true" />}
                {loading ? 'Analyzing' : 'Run AI analysis'}
              </Button>
            )}
          </div>
        </div>
      )}
    </li>
  );
};

export default memo(ThreatCard);
