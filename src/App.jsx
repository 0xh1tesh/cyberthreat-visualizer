import React, { Suspense, lazy, useCallback, useEffect, useMemo, useState } from 'react';
import { MotionConfig } from 'motion/react';
import { ArrowClockwiseIcon, GlobeHemisphereWestIcon, ListBulletsIcon, SquaresFourIcon, WarningIcon, WifiSlashIcon } from '@phosphor-icons/react';
import Header from './components/Header';
import StatusBar from './components/StatusBar';
import Overview from './components/Overview';
import ThreatFeed from './components/ThreatFeed';
import ThreatReportModal from './components/ThreatReportModal';
import { ScenarioDetails, SimulationControls } from './components/SimulationPanels';
import { ClassMix, ObservationsTimeline, PhaseIntensity } from './components/Analytics';
import { Button, Tabs } from './components/ui';
import { useThreatFeed } from './hooks/useThreatFeed';
import { SIM_SCENARIOS, useSimulation } from './hooks/useSimulation';
import { useThreatAnalysis } from './hooks/useThreatAnalysis';
import { useLayoutMode, useTheme } from './hooks/useMediaQuery';
import { useThreatView } from './hooks/useThreatView';
import PanelControls from './components/PanelControls';
import { CLASS_META, CLASS_ORDER, SEVERITY_BG, THEMES } from './lib/palette';
import { cn } from './lib/utils';

const GlobeView = lazy(() => import('./components/GlobeView'));

const PROVIDER_KEY = 'threat-globe:ai-provider';
const VALID_PROVIDERS = ['auto', 'gemini', 'openai', 'off'];

const readStoredProvider = () => {
  try {
    const stored = localStorage.getItem(PROVIDER_KEY);
    return VALID_PROVIDERS.includes(stored) ? stored : 'auto';
  } catch {
    return 'auto';
  }
};

const DEGRADED_REASONS = {
  'daily-threshold': 'the local AbuseIPDB safety limit was reached',
  disabled: 'no AbuseIPDB key is configured',
  'rate-limited': 'AbuseIPDB is rate limiting requests',
};

const describeDegraded = (reason) =>
  DEGRADED_REASONS[reason] || 'the AbuseIPDB blacklist is unavailable';

const Banner = ({ tone = 'note', icon: Icon, lead, children, action }) => (
  <div
    role={tone === 'alert' ? 'alert' : 'status'}
    className="flex max-w-xl items-center gap-2.5 bg-sheet/95 px-3 py-2 text-[13px] text-ink shadow-[0_8px_24px_-14px_rgb(0_0_0/0.4)]"
  >
    {Icon && <Icon size={15} weight="bold" className={cn('shrink-0', tone === 'alert' ? 'text-crit' : tone === 'warn' ? 'text-high' : 'text-ink-mute')} aria-hidden="true" />}
    <p className="min-w-0 flex-1"><strong className="font-semibold">{lead}</strong> {children}</p>
    {action}
  </div>
);

/** Ordinal key: one contiguous ramp, read left to right from low to critical. */
const SeverityKey = () => (
  <ul className="grid grid-cols-4 gap-0.5" aria-label="Severity key, low to critical">
    {[...CLASS_ORDER].reverse().map((key) => (
      <li key={key} className="w-12">
        <span className={cn('block h-1.5', SEVERITY_BG[CLASS_META[key].tone])} aria-hidden="true" />
        <span className="mt-1 block text-[11px] text-ink-soft">{CLASS_META[key].severity}</span>
      </li>
    ))}
  </ul>
);

const App = () => {
  const layout = useLayoutMode();
  const [theme, toggleTheme] = useTheme();
  const colors = THEMES[theme];
  const [mode, setMode] = useState('live');
  const [provider, setProvider] = useState(readStoredProvider);
  const [aiAccess, setAiAccess] = useState(() => ({ token: '', reports: new Map(), version: 0 }));
  const [panels, setPanels] = useState({ overview: true, details: true, charts: true });
  const [compactView, setCompactView] = useState('globe');
  const [sideTab, setSideTab] = useState('feed');

  const live = mode === 'live';
  const feed = useThreatFeed({ enabled: live, provider, aiToken: aiAccess.token });
  const sim = useSimulation({ active: !live });
  const { reset: resetSim } = sim;
  const analysis = useThreatAnalysis(provider, aiAccess.token);
  const changeAiToken = (token) => setAiAccess((previous) => ({ token, reports: new Map(), version: previous.version + 1 }));

  useEffect(() => {
    try {
      localStorage.setItem(PROVIDER_KEY, provider);
    } catch {
      // storage unavailable (private mode); the choice simply is not remembered
    }
  }, [provider]);

  const events = live ? feed.attacks : sim.arcs;
  const scope = live ? (feed.meta.degraded ? 'sample' : 'live') : sim.currentStep?.id;
  const view = useThreatView(events, live, scope);
  const { filter, selectedId, hoveredId, open } = view;
  const togglePanel = name => {
    view.hover(null);
    setPanels(previous => ({ ...previous, [name]: !previous[name] }));
  };
  const history = useMemo(() => filter === 'ALL' ? feed.history
    : feed.history.filter(observation => observation.classification === filter), [feed.history, filter]);

  const handleModeChange = useCallback((next) => {
    if (next === mode) return;
    setMode(next);
    if (next === 'simulation') resetSim();
  }, [mode, resetSim]);

  const { pause } = sim;
  const handleReport = useCallback(event => {
    if (!live) pause();
    open(event);
  }, [live, pause, open]);

  const feedNode = (
    <ThreatFeed
      className="flex h-full min-h-0 flex-col"
      attacks={events}
      visible={view.visible}
      status={feed.status}
      filter={filter}
      onFilterChange={view.changeFilter}
      selectedId={selectedId}
      hoveredId={hoveredId}
      analysisStates={analysis.states}
      onSelect={view.select}
      onHover={view.hover}
      onReport={handleReport}
      onAnalyze={provider === 'off' ? null : analysis.analyze}
      onRetry={feed.refresh}
    />
  );

  const overviewNode = live ? (
    <Overview
      filtered={filter !== 'ALL'}
      threats={view.visible}
      health={feed.health}
      aiHealth={feed.aiHealth}
      provider={provider}
      onProviderChange={setProvider}
      hasAiToken={Boolean(aiAccess.token)}
      onAiTokenChange={changeAiToken}
      status={feed.status}
    />
  ) : (
    <ScenarioDetails sim={sim} />
  );

  const sideNode = live ? feedNode : <SimulationControls onReport={handleReport} sim={sim} className="h-full" />;

  const analyticsNode = live ? (
    <div className="grid min-h-0 grid-cols-1 chart-grid gap-4">
      <ObservationsTimeline observations={history} sample={feed.meta.degraded} colors={colors} className="h-[148px]" />
      <ClassMix threats={view.visible} className="mix" />
    </div>
  ) : (
    <PhaseIntensity steps={sim.steps} stepIndex={sim.stepIndex} onSelect={sim.goToStep} colors={colors} className="h-[148px]" />
  );

  const otherScenario = Object.values(SIM_SCENARIOS).find((item) => item.key !== sim.scenario);
  const canRetryFeed = feed.status === 'offline' || feed.status === 'stale';
  const showFeedNotice = live && (canRetryFeed || feed.status === 'degraded');
  const feedNotice = feed.status === 'stale' ? 'Threat refresh failed.' : 'Feed unavailable.';
  const savedFeedDetail = feed.meta.degraded ? 'Showing saved sample IPs.' : 'Showing the last known data.';

  const globe = (
    <figure className="orbital-stage relative flex min-h-[350px] flex-1 flex-col" style={{ containerType: 'size' }}>
      <figcaption className="stage-caption flex items-start justify-between gap-2">
        <div>
          <h2 className="text-lg font-semibold tracking-tight text-ink">
            {live ? (feed.meta.degraded ? 'Sample origins' : 'Threat origins') : sim.scenarioMeta.title}
          </h2>
          <p className="mt-0.5 text-xs leading-4 text-ink-soft">
            {live ? (
              <>{filter !== 'ALL' && <strong>{CLASS_META[filter].severity} · </strong>}
                {view.routes.length} of {view.visible.length} sources mapped to one monitoring node</>
            ) : `Simulation · Phase ${sim.stepIndex + 1} of ${sim.steps.length} · ${sim.currentStep?.title}`}
          </p>
        </div>
        <PanelControls layout={layout} live={live} panels={panels} toggle={togglePanel} />
      </figcaption>
      <div className="absolute inset-0">
        <Suspense fallback={<div className="grid h-full place-items-center text-[13px] text-ink-mute" role="status">Loading the globe</div>}>
          <GlobeView
            attacks={view.routes}
            currentStep={sim.currentStep}
            highlightedCountries={sim.currentStep?.affectedRegions}
            colors={THEMES.dark}
            isPlaying={sim.isPlaying}
            onAttackClick={handleReport}
            onHoverAttack={view.hover}
            selectedId={selectedId}
            hoveredId={hoveredId}
          />
        </Suspense>
      </div>

      <div className="stage-legend pointer-events-none flex items-end justify-between gap-3">
        <SeverityKey />
        <p className="stage-hint hidden text-right text-[11.5px] leading-[1.45] text-ink-mute lg:block">
          Drag to rotate · Select a route for details
        </p>
      </div>

      {live && events.length > 0 && view.visible.length === 0 && (
        <p className="absolute inset-x-0 bottom-14 text-center text-[13px] text-ink-mute">No threats match this filter.</p>
      )}

      {!live && sim.complete && (
        <div className="absolute inset-0 z-20 grid place-items-center bg-paper/60 p-4">
          <div role="dialog" aria-label="Simulation complete" className="w-full max-w-sm border-t-[6px] border-ink bg-sheet p-6 shadow-[0_24px_60px_-20px_rgb(0_0_0/0.4)]">
            <p className="condensed text-[30px] leading-8 font-extrabold text-ink">Replay complete</p>
            <p className="mt-1.5 text-sm text-ink-soft">All {sim.steps.length} phases of {sim.scenarioMeta.label} have played.</p>
            <div className="mt-5 flex gap-2">
              <Button variant="solid" size="md" onClick={sim.reset}>Replay</Button>
              <Button size="md" onClick={() => sim.selectScenario(otherScenario.key)}>Switch to {otherScenario.label}</Button>
            </div>
          </div>
        </div>
      )}
    </figure>
  );

  const compactTabs = [
    { value: 'globe', label: 'Globe', icon: GlobeHemisphereWestIcon },
    { value: 'feed', label: live ? 'Feed' : 'Controls', icon: ListBulletsIcon },
    { value: 'overview', label: live ? 'Overview' : 'Scenario', icon: SquaresFourIcon },
  ];

  return (
    <MotionConfig reducedMotion="user">
      <div className="flex h-dvh flex-col text-ink" inert={view.report ? '' : undefined}>
        <Header
          mode={mode}
          manualOnly={feed.aiHealth?.manualOnly}
          onModeChange={handleModeChange}
          provider={provider}
          onProviderChange={setProvider}
          status={live ? feed.status : 'simulation'}
          theme={theme}
          onToggleTheme={toggleTheme}
        />

        {showFeedNotice && (
          <div className="shrink-0 border-b border-rule px-4 py-1 sm:px-5">
            {canRetryFeed ? (
              <Banner
                tone="alert"
                icon={WifiSlashIcon}
                lead={feedNotice}
                action={(
                  <Button variant="alert" onClick={feed.refresh}>
                    <ArrowClockwiseIcon size={13} aria-hidden="true" /> Retry
                  </Button>
                )}
              >
                {feed.attacks.length > 0 ? savedFeedDetail : 'Retrying automatically.'}
              </Banner>
            ) : (
              <Banner tone="warn" icon={WarningIcon} lead="Showing sample IPs.">
                Live collection is limited because {describeDegraded(feed.meta.degradedReason)}.
              </Banner>
            )}
          </div>
        )}

        <main
          tabIndex={layout === 'compact' && compactView === 'globe' ? 0 : -1}
          style={{ gridTemplateColumns: [
            layout === 'wide' && panels.overview && '300px',
            'minmax(0,1fr)',
            panels.details && (layout === 'wide' ? '372px' : '336px'),
          ].filter(Boolean).join(' ') }}
          className={cn(
            'min-h-0 flex-1',
            layout !== 'compact' && 'grid grid-rows-[minmax(0,1fr)] gap-2 p-2',
            layout === 'compact' && 'flex flex-col',
            layout === 'compact' && compactView === 'globe' && 'scroll-thin overflow-y-auto',
          )}
        >
          {layout === 'wide' && (
            <aside id="overview" hidden={!panels.overview} className="panel scroll-thin overflow-y-auto" aria-label={live ? 'Overview' : 'Scenario'}>{overviewNode}</aside>
          )}

          {(layout !== 'compact' || compactView === 'globe') && (
            <div className={cn('map-column scroll-thin flex min-w-0 flex-col gap-2 overflow-y-auto', layout === 'compact' ? 'flex-auto shrink-0' : 'min-h-0 flex-1')}>
              {globe}
              <div id="charts" hidden={!panels.charts} className="shrink-0">{panels.charts && analyticsNode}</div>
            </div>
          )}

          {layout === 'wide' && (
            <aside id="details" hidden={!panels.details} className="panel flex min-h-0 flex-col" aria-label={live ? 'Threat feed' : 'Simulation controls'}>{sideNode}</aside>
          )}

          {layout === 'medium' && (
            <aside id="details" hidden={!panels.details} className="panel flex min-h-0 flex-col gap-4" aria-label="Details">
              <Tabs
                label="Side panel"
                options={[
                  { value: 'feed', label: live ? 'Feed' : 'Controls' },
                  { value: 'overview', label: live ? 'Overview' : 'Scenario' },
                ]}
                value={sideTab}
                onChange={setSideTab}
              />
              <div className="scroll-thin flex min-h-0 flex-1 flex-col overflow-y-auto">
                {sideTab === 'feed' ? sideNode : overviewNode}
              </div>
            </aside>
          )}

          {layout === 'compact' && compactView === 'feed' && (
            <div className="flex min-h-0 min-w-0 flex-1 flex-col px-4 py-4">{sideNode}</div>
          )}
          {layout === 'compact' && compactView === 'overview' && (
            <div className="scroll-thin flex min-w-0 flex-1 flex-col gap-8 overflow-y-auto px-4 py-5 [&>*]:shrink-0">
              {overviewNode}
              {analyticsNode}
            </div>
          )}
        </main>

        {layout === 'compact' && (
          <nav aria-label="Sections" className="flex shrink-0 border-t border-ink pb-[env(safe-area-inset-bottom)]">
            {compactTabs.map((tab) => (
              <button
                key={tab.value}
                type="button"
                aria-current={compactView === tab.value ? 'page' : undefined}
                onClick={() => { view.hover(null); setCompactView(tab.value); }}
                className={cn(
                  'flex flex-1 flex-col items-center gap-0.5 py-2 text-xs font-medium transition-colors',
                  compactView === tab.value ? 'bg-ink text-paper' : 'text-ink-mute',
                )}
              >
                <tab.icon size={20} weight={compactView === tab.value ? 'fill' : 'regular'} aria-hidden="true" />
                {tab.label}
              </button>
            ))}
          </nav>
        )}

        <StatusBar health={feed.health} mode={mode} status={feed.status} lastUpdated={feed.lastUpdated} meta={feed.meta} count={view.routes.length} />

      </div>
      <ThreatReportModal key={aiAccess.version} threat={view.report} isOpen={Boolean(view.report)} onClose={view.close} aiProvider={provider} aiToken={aiAccess.token} reports={aiAccess.reports} />
    </MotionConfig>
  );
};

export default App;
