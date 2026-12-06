import { getSecurityMonitor } from '../api.js';
import { el } from '../ui.js';
import { barChart } from '../charts.js';
import { timeElement } from '../time.js';
import { text, shell, card, state, safeError, badge } from './shared.js';

export async function renderSecurityMonitor(host) {
  const root = shell('Security Monitor', 'A recent view of requests that passed or were blocked.', 'Allowed means a check permitted the request. Blocked means a security rule stopped it.'); host.append(root);
  const graph = card('Hourly requests'); const list = card('Recent security events'); root.append(graph, list); state(graph, 'Loading activity…'); state(list, 'Loading events…');
  try { const data = await getSecurityMonitor();
    graph.replaceChildren(el('h2', 'section-title', 'Hourly requests'));
    if (Array.isArray(data.hourly) && data.hourly.length && data.hourly.some(x=>Number(x.allowed)>0 || Number(x.blocked)>0)) graph.append(barChart('Hourly requests', 'Allowed and blocked requests by hour', data.hourly.map(x=>text(x.h)), [{ name: 'Allowed', values: data.hourly.map(x=>Number(x.allowed)||0), className: 'chart-allowed' }, { name: 'Blocked', values: data.hourly.map(x=>Number(x.blocked)||0), className: 'chart-blocked' }]));
    else state(graph, 'No hourly activity is available.');
    list.replaceChildren(el('h2', 'section-title', 'Recent security events'));
    const controls = el('div', 'button-row'); const sel = el('select', 'filter-select'); sel.setAttribute('aria-label', 'Filter security events');
    [['ALL','All events'],['BLOCKED','Blocked'],['SUCCESS','Allowed'],['INFO','Needs review'],['AUDIT','Audit records']].forEach(([v,l]) => sel.add(new Option(l,v)));
    const rows = el('div', 'event-list'); controls.append(sel); list.append(controls, rows);
    const draw = () => { rows.replaceChildren(); const filtered = (data.events || []).filter(x => sel.value === 'ALL' || x.kind === sel.value); if (!filtered.length) { state(rows, 'No events match this filter.'); return; }
      filtered.forEach(x => { const item = el('article','phase-row'); item.append(badge(x.kind, x.kind === 'BLOCKED' ? 'badge-danger' : ''), el('b','',text(x.source)), timeElement(x.time), el('p','',text(x.message))); rows.append(item); }); };
    sel.addEventListener('change', draw); draw();
  } catch (e) { safeError(graph,e); safeError(list,e); }
}

