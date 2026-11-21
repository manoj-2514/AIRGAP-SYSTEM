import { getOverview } from '../api.js';
import { el, clear, countUp, stateCard, tooltip } from '../ui.js';
import { timeElement } from '../time.js';

function chartSvg(title, description, values, labels, color, type = 'line') {
  const figure = el('figure', 'chart-figure'); const heading = el('div', 'chart-heading'); heading.append(el('h3', '', title)); figure.append(heading);
  const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg'); svg.setAttribute('viewBox', '0 0 600 230'); svg.setAttribute('role', 'img'); svg.setAttribute('aria-label', description);
  const maximum = Math.max(1, ...values); const x0 = 42, x1 = 580, top = 20, bottom = 180;
  for (let i = 0; i < 4; i += 1) { const y = top + (bottom - top) * i / 3; const line = document.createElementNS(svg.namespaceURI, 'line'); line.setAttribute('x1', String(x0)); line.setAttribute('x2', String(x1)); line.setAttribute('y1', String(y)); line.setAttribute('y2', String(y)); line.setAttribute('class', 'chart-gridline'); svg.append(line); }
  const points = values.map((v, i) => ({ x: x0 + ((x1 - x0) * i / Math.max(1, values.length - 1)), y: bottom - ((bottom - top) * v / maximum) }));
  if (type === 'bars') {
    const gap = 18, width = Math.min(64, (x1 - x0) / Math.max(values.length, 1) - gap);
    points.forEach((p, i) => { const rect = document.createElementNS(svg.namespaceURI, 'rect'); rect.setAttribute('x', String(p.x - width / 2)); rect.setAttribute('y', String(p.y)); rect.setAttribute('width', String(width)); rect.setAttribute('height', String(bottom - p.y)); rect.setAttribute('rx', '8'); rect.setAttribute('class', i % 2 ? 'chart-bar chart-bar-alt' : 'chart-bar'); svg.append(rect); });
  } else {
    const poly = document.createElementNS(svg.namespaceURI, 'polyline'); poly.setAttribute('points', points.map((p) => `${p.x},${p.y}`).join(' ')); poly.setAttribute('fill', 'none'); poly.setAttribute('class', 'chart-line'); poly.setAttribute('stroke', color); svg.append(poly);
    points.forEach((p) => { const dot = document.createElementNS(svg.namespaceURI, 'circle'); dot.setAttribute('cx', String(p.x)); dot.setAttribute('cy', String(p.y)); dot.setAttribute('r', '4'); dot.setAttribute('class', 'chart-point'); svg.append(dot); });
  }
  const labelGroup = el('div', 'chart-labels'); labels.forEach((label) => labelGroup.append(el('span', '', label))); figure.append(svg, labelGroup); return figure;
}

function statCard(title, value, note, tone = 'blue') {
  const card = el('article', `stat-card stat-${tone}`); card.append(el('span', 'stat-title', title)); const number = el('strong', 'stat-value'); card.append(number, el('span', 'stat-note', note)); countUp(number, value); return card;
}

function eventList(events) {
  const list = el('ol', 'event-list');
  if (!events?.length) { list.append(stateCard('Nothing to show yet', 'Recent events will appear here when the backend records activity.')); return list; }
  events.slice(0, 5).forEach((item) => {
    const row = el('li', 'event-row'); const mark = el('span', `event-mark event-${String(item.kind || 'INFO').toLowerCase()}`, item.kind === 'BLOCKED' ? '!' : '•'); mark.setAttribute('aria-hidden', 'true');
    const content = el('span', 'event-copy'); const meta = el('small'); meta.append(document.createTextNode(`${item.source || 'System'} · `), timeElement(item.time)); content.append(el('b', '', item.message || 'Activity recorded'), meta); row.append(mark, content); list.append(row);
  }); return list;
}

export async function renderOverview(root) {
  clear(root); const header = el('header', 'page-heading'); header.append(el('p', 'eyebrow', 'YOUR LOCAL AI WORKSPACE'), el('h1', '', 'Good day, Operator'), el('p', 'muted', 'A simple view of what is happening and what may need your attention.')); root.append(header);
  const cards = el('div', 'answer-grid'); cards.append(stateCard('Checking the system…', 'Loading current status.', 'loading'), stateCard('What happened recently?', 'Loading recent activity.', 'loading'), stateCard('What needs my action?', 'Loading pending reviews.', 'loading')); root.append(cards);
  try {
    const data = await getOverview(); clear(cards);
    const status = String(data.airGap?.status || 'UNKNOWN').toUpperCase(); const tone = status === 'ISOLATED' ? 'safe' : status === 'NOT_ISOLATED' ? 'risk' : 'watch';
    const alertException = Boolean(data.airGap?.alertExceptionActive); const safety = el('article', `answer-card answer-${tone}`); safety.append(el('span', 'answer-label', 'IS THE SYSTEM SAFE?'), el('strong', '', alertException ? 'Slack alert exception active' : status === 'ISOLATED' ? 'Isolation reported' : status === 'NOT_ISOLATED' ? 'Network access detected' : 'Status needs checking'), el('p', '', alertException ? 'Optional Slack alerts can reach the internet, so this host is not fully isolated while alerts are enabled. The operating-system firewall still controls actual access.' : status === 'ISOLATED' ? 'The backend reports an isolated network posture. Confirm that the computer’s firewall is enabled too.' : status === 'NOT_ISOLATED' ? 'The backend reports a route to another network. Check the computer’s firewall before handling sensitive data.' : 'The backend has not supplied a clear isolation status. Treat this as unverified until you check the host.'));
    const recent = el('article', 'answer-card answer-recent'); recent.append(el('span', 'answer-label', 'WHAT HAPPENED RECENTLY?'), eventList(data.events));
    const needs = el('article', 'answer-card answer-action'); const pending = Number(data.pendingApprovals) || 0; needs.append(el('span', 'answer-label', 'WHAT NEEDS MY ACTION?'), el('strong', '', pending ? `${pending} review${pending === 1 ? '' : 's'} waiting` : 'No reviews waiting'), el('p', '', pending ? 'Open the approval queue to review requests.' : 'You are caught up for now.'));
    const action = el('a', 'button button-primary', pending ? 'Review approvals' : 'Approval queue'); action.href = '#/approvals'; needs.append(action); cards.append(safety, recent, needs);
    const stats = el('div', 'stats-grid'); stats.append(statCard('Requests handled', Number(data.toolCalls) || 0, 'Reported by the backend', 'blue'), statCard('Blocked activity', Number(data.blocked) || 0, 'Recorded as blocked', 'rose'), statCard('Active rules', Number(data.activePolicies) || 0, `${Number(data.totalPolicies) || 0} rules in total`, 'green'), statCard('Items for review', pending, 'Waiting for an operator', 'amber')); root.append(stats);
    const chartGrid = el('div', 'chart-grid'); const activity = Array.isArray(data.activity) ? data.activity : []; chartGrid.append(chartSvg('Activity through the day', 'Requests and blocked actions over time', activity.map((x) => Number(x.runs) || 0), activity.map((x) => x.h), '#4568d8'));
    const threatCats = Array.isArray(data.threatCats) ? data.threatCats : []; chartGrid.append(chartSvg('Reported threat types', 'Number of reported events by category', threatCats.map((x) => Number(x.count) || 0), threatCats.map((x) => x.name), '#d36b80', 'bars')); root.append(chartGrid);
    const note = el('p', 'data-note', 'Dashboard totals reflect the selected data source.'); note.append(tooltip('Data source', 'In demo mode, values are examples. In live mode, values come from the backend.')); root.append(note);
  } catch (error) {
    clear(cards); cards.append(stateCard('Could not load the overview', error.message || 'Check the connection and try again.', 'error', 'Try again', () => renderOverview(root)));
  }
}
