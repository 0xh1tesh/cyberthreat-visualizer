import React from 'react';
import { MoonIcon, SunIcon } from '@phosphor-icons/react';
import { IconButton, LiveDot, Tabs } from './ui';
import { useNow } from '../hooks/useNow';
import { cn } from '../lib/utils';
import Wordmark from './Wordmark';

const MODE_OPTIONS = [
  { value: 'live', label: 'Live' },
  { value: 'simulation', label: 'Simulation' },
];

const AI_OPTIONS = [
  { value: 'auto', label: 'Auto' },
  { value: 'gemini', label: 'Gemini' },
  { value: 'openai', label: 'OpenAI' },
  { value: 'off', label: 'Off (rules only)' },
];

const STATUS_META = {
  connecting: { label: 'Connecting', live: false, tone: 'text-ink-mute' },
  live: { label: 'Live', live: true, tone: 'text-ink' },
  degraded: { label: 'Sample data', live: false, tone: 'text-crit' },
  stale: { label: 'Stale data', live: false, tone: 'text-crit' },
  offline: { label: 'Offline', live: false, tone: 'text-crit' },
  simulation: { label: 'Replay', live: false, tone: 'text-ink-mute' },
};

const dateline = new Intl.DateTimeFormat('en-GB', { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric', timeZone: 'UTC' });

const Clock = () => {
  const now = new Date(useNow(1000));
  return (
    <p className="hidden items-baseline gap-2 xl:flex">
      <span className="text-xs text-ink-mute">{dateline.format(now)}</span>
      <time dateTime={now.toISOString()} className="text-[13px] font-medium tabular text-ink">
        {now.toISOString().slice(11, 19)} UTC
      </time>
    </p>
  );
};

export const ConnectionStatus = ({ status, className }) => {
  const meta = STATUS_META[status] || STATUS_META.connecting;
  return (
    <span role="status" className={cn('inline-flex items-center gap-2 text-[13px] font-semibold', meta.tone, className)}>
      <LiveDot active={meta.live} />
      <span className="max-sm:sr-only">{meta.label}</span>
    </span>
  );
};

export const AiProviderSelect = ({ manualOnly, provider, onProviderChange, mobile = false }) => {
  const options = manualOnly ? AI_OPTIONS.filter(option => ['gemini', 'off'].includes(option.value)) : AI_OPTIONS;
  return (
    <label className={mobile
      ? 'mt-2 flex items-center justify-between gap-3 border-t border-rule pt-3 text-[13px] text-ink md:hidden'
      : 'hidden items-center gap-2 text-xs text-ink-mute md:flex'}>
      {manualOnly ? (mobile ? 'AI provider' : 'AI on demand') : 'AI classifier'}
      <select
        value={manualOnly && provider === 'auto' ? 'gemini' : provider}
        onChange={(event) => onProviderChange(event.target.value)}
        className="h-8 border border-rule bg-paper px-1.5 text-[13px] text-ink transition-colors hover:border-ink"
      >
        {options.map(option => <option key={option.value} value={option.value}>{option.label}</option>)}
      </select>
    </label>
  );
};

const Header = ({ mode, manualOnly, onModeChange, provider, onProviderChange, status, theme, onToggleTheme }) => (
  <header className="masthead shrink-0 border-b border-rule bg-sheet px-4 sm:px-5">
    <div className="flex h-12 items-center gap-4 sm:gap-8">
      <Wordmark />

      <Tabs label="Data mode" options={MODE_OPTIONS} value={mode} onChange={onModeChange} bare className="self-stretch [&>button]:h-full [&>button]:items-center [&>button]:py-0" />

      <div className="ml-auto flex items-center gap-2 sm:gap-5">
        <Clock />
        <AiProviderSelect manualOnly={manualOnly} provider={provider} onProviderChange={onProviderChange} />
        <ConnectionStatus status={status} />
        <IconButton label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'} onClick={onToggleTheme}>
          {theme === 'dark' ? <SunIcon size={17} /> : <MoonIcon size={17} />}
        </IconButton>
      </div>
    </div>
  </header>
);

export default Header;
