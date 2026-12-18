import React from 'react';
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Swatch } from './ui';
import { CLASS_META, CLASS_ORDER } from '../lib/palette';

const axisTick = (colors) => ({ fill: colors.inkMute, fontSize: 11, fontFamily: 'Archivo Variable, sans-serif' });

const ChartTooltip = ({ active, payload, label, unit = 'observations' }) => {
  if (!active || !payload?.length) return null;
  const rows = payload.filter((item) => item.value > 0);
  return (
    <div className="min-w-36 border border-ink bg-sheet px-3 py-2 text-xs shadow-[0_10px_28px_-12px_rgb(0_0_0/0.35)]">
      <p className="condensed mb-1 text-sm font-bold text-ink">{label}</p>
      {rows.length === 0 && <p className="text-ink-mute">No {unit}</p>}
      {rows.map((item) => (
        <p key={item.dataKey} className="flex items-center justify-between gap-4 text-ink-soft">
          <span className="flex items-center gap-1.5">
            {CLASS_META[item.dataKey] && <Swatch classification={item.dataKey} />}
            {item.name}
          </span>
          <span className="tabular text-ink">{item.value}</span>
        </p>
      ))}
    </div>
  );
};

export const ObservationBars = ({ data, colors }) => (
  <ResponsiveContainer width="100%" height="100%">
    <BarChart data={data} margin={{ top: 6, right: 0, left: -26, bottom: 0 }} barCategoryGap={2}>
      <XAxis dataKey="tick" tick={axisTick(colors)} tickLine={false} axisLine={{ stroke: colors.ink }} interval={3} />
      <YAxis allowDecimals={false} tick={axisTick(colors)} tickLine={false} axisLine={false} tickCount={3} />
      <Tooltip content={<ChartTooltip />} cursor={{ fill: colors.rule, fillOpacity: 0.45 }} />
      {[...CLASS_ORDER].reverse().map((key) => (
        <Bar key={key} dataKey={key} name={CLASS_META[key].label} stackId="a" fill={colors[CLASS_META[key].tone]} stroke={colors.paper} strokeWidth={1} isAnimationActive={false} />
      ))}
    </BarChart>
  </ResponsiveContainer>
);

export const PhaseBars = ({ data, stepIndex, onSelect, colors }) => (
  <ResponsiveContainer width="100%" height="100%">
    <BarChart data={data} margin={{ top: 6, right: 0, left: -26, bottom: 0 }} barCategoryGap={6}>
      <XAxis dataKey="index" tickFormatter={(value) => value + 1} tick={axisTick(colors)} tickLine={false} axisLine={{ stroke: colors.ink }} />
      <YAxis domain={[0, 100]} ticks={[0, 50, 100]} tick={axisTick(colors)} tickLine={false} axisLine={false} />
      <Tooltip content={<ChartTooltip unit="data" />} labelFormatter={(value) => data[value]?.title} cursor={{ fill: colors.rule, fillOpacity: 0.45 }} />
      <Bar dataKey="score" name="Mean score" isAnimationActive={false} onClick={(entry) => onSelect(entry.index)}>
        {data.map((entry) => (
          <Cell key={entry.index} fill={entry.index === stepIndex ? colors.ink : colors.rule} cursor="pointer" />
        ))}
      </Bar>
    </BarChart>
  </ResponsiveContainer>
);
