import React from 'react';
import { ChartBarIcon, SidebarSimpleIcon } from '@phosphor-icons/react';
import { IconButton } from './ui';

const Toggle = ({ id, label, expanded, onToggle, children }) => (
  <IconButton
    label={`${expanded ? 'Collapse' : 'Expand'} ${label}`}
    aria-controls={id}
    aria-expanded={expanded}
    onClick={onToggle}
    className="rounded-md aria-expanded:bg-wash aria-expanded:text-ink"
  >
    {children}
  </IconButton>
);

export default function PanelControls({ layout, live, panels, toggle }) {
  return (
    <div role="group" aria-label="Panel visibility" className="flex shrink-0 gap-1">
      {layout === 'wide' && (
        <Toggle id="overview" label={live ? 'overview' : 'scenario'} expanded={panels.overview} onToggle={() => toggle('overview')}>
          <SidebarSimpleIcon size={18} weight="duotone" aria-hidden="true" />
        </Toggle>
      )}
      <Toggle id="charts" label="charts" expanded={panels.charts} onToggle={() => toggle('charts')}>
        <ChartBarIcon size={18} weight="duotone" aria-hidden="true" />
      </Toggle>
      {layout !== 'compact' && (
        <Toggle id="details" label={layout === 'medium' ? 'details' : live ? 'threat feed' : 'simulation controls'} expanded={panels.details} onToggle={() => toggle('details')}>
          <SidebarSimpleIcon size={18} weight="duotone" className="rotate-180" aria-hidden="true" />
        </Toggle>
      )}
    </div>
  );
}
