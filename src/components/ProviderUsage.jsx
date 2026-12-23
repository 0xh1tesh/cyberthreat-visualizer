import React from 'react';
import { Section } from './ui';
import { useNow } from '../hooks/useNow';

const names = {
  abuseipdb: 'AbuseIPDB', ipinfo: 'IPinfo', otx: 'OTX', shodan: 'Shodan',
  gemini: 'Gemini', openai: 'OpenAI', upstash: 'Upstash',
};
const labels = {
  enabled: 'Active', enabled_public: 'Public', unauthorized: 'Access denied',
  rate_limited: 'Rate limited', offline: 'Offline', missing_key: 'No key', disabled: 'Disabled',
};
const fmt = n => Number.isFinite(n) ? n.toLocaleString('en-US') : '—';

function describe(key, quota, calls, aiHealth) {
  const { limit, remaining, localLimit, configured, attempts } = quota;
  const aiStatus = !configured ? 'No key' : !aiHealth ? 'Checking'
    : !aiHealth.authorized || !aiHealth.budgetConfigured ? 'Gated'
      : aiHealth.provider === key || key === 'upstash' ? 'Ready' : 'Standby';
  const local = calls == null ? null : `${fmt(calls)} OK today`;
  const result = { detail: local, value: 'Limit unknown' };
  if (!Object.keys(quota).length && calls == null) return { value: 'Unavailable' };
  if (key === 'gemini') {
    return {
      value: `${fmt(quota.used)} / ${fmt(limit)} · 24h`,
      detail: `${fmt(quota.minuteUsed)} / ${fmt(quota.minuteLimit)} per min · local limits`,
      fraction: limit ? quota.used / limit : null,
      status: aiStatus,
    };
  }
  if (key === 'upstash' || key === 'openai') {
    result.status = aiStatus;
    result.detail = `${fmt(attempts)} ${key === 'upstash' ? 'commands' : 'attempts'} since start`;
    if (!configured) result.value = 'Inactive';
  }
  if (key === 'abuseipdb' && localLimit) {
    result.value = `${fmt(calls)} / ${localLimit} local`;
    result.detail = `Blacklist · ${fmt(calls)} / ${localLimit} local today`;
    result.fraction = calls / localLimit;
    if (calls >= localLimit) result.status = 'Local cap';
  }
  if (Number.isFinite(remaining)) {
    const credit = key === 'shodan';
    result.value = credit ? `${fmt(remaining)} credits` : `${fmt(remaining)} left`;
    const unit = { ipinfo: 'monthly', abuseipdb: 'daily', shodan: 'query credits', openai: 'requests', otx: 'requests' }[key];
    const cap = limit == null ? 'Cap unknown' : `${fmt(limit)} ${unit}`;
    result.detail = [cap, result.detail].filter(Boolean).join(' · ');
    result.fraction = limit > 0 ? (limit - remaining) / limit : null;
  }
  if (quota.unavailable) result.detail = 'Quota unavailable \u00b7 ' + (result.detail || 'Retry pending');
  return result;
}

export default function ProviderUsage({ health, aiHealth }) {
  const now = useNow(8000);
  const accounts = health?.quotas || {};
  return (
    <Section title="API usage" className="provider-panel"
      action={health?.stale ? <span role="status" className="text-xs text-high">Refresh failed</span>
        : <span className="text-[11px] text-ink-mute">Today &middot; UTC</span>}>
      <ul className="quota-list">
        {Object.entries(names).map(([key, name]) => {
          const q = accounts[key] || {};
          const row = describe(key, q, health?.usage?.[key], aiHealth);
          const status = !health ? 'Checking' : health.stale ? 'Stale'
            : row.status || labels[health.providers?.[key]] || 'Unknown';
          const age = q.observedAt ? Math.max(0, Math.floor((now - q.observedAt) / 1000)) : null;
          const stamp = age == null ? '' : age < 60 ? `${age}s ago` : `${Math.floor(age / 60)}m ago`;
          const reset = q.resetAt ? new Date(q.resetAt).toISOString().slice(11, 16) + ' UTC' : '';
          const title = reset ? 'Resets at ' + reset : 'Last account reading ' + stamp;
          return (
            <li key={key} className="quota-row">
              <div><strong>{name}</strong>
                <span className={['Active', 'Public', 'Ready'].includes(status) ? 'good' : ['Rate limited', 'Access denied', 'Offline', 'Local cap', 'Stale'].includes(status) ? 'text-crit' : 'text-ink-mute'}>{status}</span>
                <b>{!health ? '...' : q.unavailable && q.observedAt ? 'Last · ' : ''}{health && row.value}</b>
              </div>
              <div className="quota-detail">
                <span>{row.detail || 'Awaiting usage'}</span>
                {stamp && <span title={title}>{stamp}</span>}
              </div>
              {reset && <p className="text-ink-mute">Resets at {reset}</p>}
              {Number.isFinite(row.fraction) && <div className="quota-track" aria-hidden="true">
                <i style={{ width: `${100 * Math.min(1, Math.max(0, row.fraction))}%` }} className={row.fraction >= 0.9 ? 'bg-crit' : 'bg-current'} />
              </div>}
            </li>
          );
        })}
      </ul>
    </Section>
  );
}
