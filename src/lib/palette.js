// Class labels and severity colors are shared by the chart, feed and globe.
export const CLASS_META = {
  DDOS: { key: 'DDOS', label: 'DDoS', severity: 'Critical', tone: 'crit', rank: 3, color: '#95483e' },
  MALWARE: { key: 'MALWARE', label: 'Malware', severity: 'High', tone: 'high', rank: 2, color: '#925c2e' },
  SCAN: { key: 'SCAN', label: 'Scan', severity: 'Medium', tone: 'med', rank: 1, color: '#6b6e42' },
  LOW: { key: 'LOW', label: 'Low risk', severity: 'Low', tone: 'low', rank: 0, color: '#577381' },
};

export const CLASS_ORDER = ['DDOS', 'MALWARE', 'SCAN', 'LOW'];

export const classMeta = (classification) =>
  CLASS_META[String(classification || '').toUpperCase()] || CLASS_META.LOW;

export const SEVERITY_BG = { crit: 'bg-crit', high: 'bg-high', med: 'bg-med', low: 'bg-low' };

// Mirrors the CSS tokens in global.css for canvas / SVG / WebGL consumers that cannot read them.
export const THEMES = {
  light: {
    paper: '#f3f3f0', ink: '#161615', inkSoft: '#55554f', inkMute: '#6b6b65', rule: '#d6d6d0',
    sea: '#e2e3df', land: '#f9f9f6', coast: 'rgba(22,22,21,0.42)', grid: 'rgba(22,22,21,0.08)',
    crit: '#95483e', high: '#925c2e', med: '#6b6e42', low: '#577381',
  },
  dark: {
    paper: '#111213', ink: '#d7d7d4', inkSoft: '#b9bbbc', inkMute: '#999da1', rule: '#343639',
    sea: '#202630', land: '#56616e', coast: 'rgba(211,220,230,0.62)', grid: 'rgba(199,211,228,0.16)',
    crit: '#d18173', high: '#c9a170', med: '#adad84', low: '#88a2b2',
  },
};

export const classColor = (classification, colors) => colors[classMeta(classification).tone];

// Hex → rgba string for canvas / WebGL consumers.
export const withAlpha = (hex, alpha = 1) => {
  const match = /^#([a-f\d]{6})$/i.exec(String(hex || ''));
  if (!match) return `rgba(124,124,118,${alpha})`;
  const value = match[1];
  const r = parseInt(value.slice(0, 2), 16);
  const g = parseInt(value.slice(2, 4), 16);
  const b = parseInt(value.slice(4, 6), 16);
  return `rgba(${r},${g},${b},${alpha})`;
};
