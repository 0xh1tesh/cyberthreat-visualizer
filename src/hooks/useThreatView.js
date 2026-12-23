import { useCallback, useMemo, useState } from 'react';
import { toNewThreat } from '../lib/threat-normalize';

const LIMIT = 12;
const EMPTY = { selectedId: null, hoveredId: null, reporting: false };

// Keep ordinary hovers on the same array so Globe.gl can reuse its geometry.
function useRoutes(ranked, live, selectedId, hoveredId) {
  const top = useMemo(() => live ? ranked.slice(0, LIMIT) : ranked, [ranked, live]);
  const pin = id => id && !top.some(a => a.id === id) ? id : null;
  const selected = pin(selectedId);
  const hovered = pin(hoveredId);
  return useMemo(() => {
    if (!selected && !hovered) return top;
    const routes = top.slice();
    let slot = routes.length - 1;
    for (const id of new Set([selected, hovered])) {
      if (!id) continue;
      while (routes[slot].id === selectedId || routes[slot].id === hoveredId) slot--;
      routes[slot--] = ranked.find(a => a.id === id);
    }
    return routes;
  }, [ranked, top, selected, hovered, selectedId, hoveredId]);
}

export function useThreatView(attacks, live, scope) {
  const [filter, setFilter] = useState('ALL');
  const [focus, setFocus] = useState(EMPTY);
  const [lastScope, setLastScope] = useState(scope);
  const ranked = useMemo(() => {
    if (!live) return attacks;
    const matched = attacks.filter(a => filter === 'ALL' || a.classification === filter);
    return matched.sort((a, b) => b.score - a.score);
  }, [attacks, live, filter]);
  const visible = useMemo(() => ranked.map(toNewThreat), [ranked]);
  const selected = visible.find(t => t.id === focus.selectedId);
  const hovered = visible.find(t => t.id === focus.hoveredId);
  const routes = useRoutes(ranked, live, selected?.id, hovered?.id);

  // Discard stale IDs before rendering children, even when a sample reuses a live IP.
  if (scope !== lastScope) {
    setLastScope(scope);
    setFocus(EMPTY);
    setFilter('ALL');
  } else if ((!selected && focus.selectedId) || (!hovered && focus.hoveredId)) {
    setFocus({ selectedId: selected?.id ?? null, hoveredId: hovered?.id ?? null, reporting: false });
  }

  const select = useCallback(id => {
    setFocus(f => ({ ...f, selectedId: f.selectedId === id ? null : id, reporting: false }));
  }, []);
  const hover = useCallback(id => {
    setFocus(f => f.reporting || f.hoveredId === id ? f : { ...f, hoveredId: id });
  }, []);
  const open = useCallback(event => {
    setFocus({ selectedId: event.id, hoveredId: null, reporting: true });
  }, []);
  const close = useCallback(() => setFocus(f => ({ ...f, reporting: false })), []);
  const changeFilter = useCallback(value => {
    setFilter(value);
    hover(null);
  }, [hover]);

  return {
    routes, visible, filter, changeFilter, select, hover, open, close,
    selectedId: selected?.id, hoveredId: hovered?.id, report: focus.reporting ? selected : null,
  };
}
