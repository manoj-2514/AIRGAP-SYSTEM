import { USE_MOCKS } from '../config.js';
import { getAudit, getAuditHead, verifyAudit } from '../api.js';
import { el, clear, stateCard, toast, tooltip } from '../ui.js';
import { timeElement } from '../time.js';

const PAGE_SIZE = 10;
let rows = []; let filtered = []; let pageNumber = 0; let searchTerm = ''; let decisionFilter = 'All';
function decisionLabel(event) {
  const action = String(event.action || '').toLowerCase();
  if (action.includes('approved') || event.decision === 'APPROVED') return 'Approved';
  if (event.decision === 'BLOCK' || event.decision === 'DENIED') return 'Blocked';
  if (event.decision === 'REQUIRE_APPROVAL') return 'Needs review';
  return 'Allowed';
}
function safeCell(value) { const text = String(value ?? ''); return /^[=+\-@]/.test(text) ? `'${text}` : text; }
function csvField(value) { return `"${safeCell(value).replace(/"/g, '""')}"`; }
function downloadCsv(events) {
  const header = ['Time', 'Event', 'Decision', 'Details']; const lines = [header, ...events.map((event) => [event.timestamp, event.action, decisionLabel(event), `${event.component || ''} | ${event.user || ''} | ${event.payload || ''}`])].map((line) => line.map(csvField).join(','));
  const blob = new Blob([`\uFEFF${lines.join('\r\n')}`], { type: 'text/csv;charset=utf-8' }); const url = URL.createObjectURL(blob); const anchor = el('a'); anchor.href = url; anchor.download = 'clarix-activity.csv'; document.body.append(anchor); anchor.click(); anchor.remove(); URL.revokeObjectURL(url);
}
function applyFilters() {
  const term = searchTerm.toLocaleLowerCase();
  filtered = rows.filter((event) => {
    const label = decisionLabel(event); const matchesFilter = decisionFilter === 'All' || label === decisionFilter;
    const text = `${event.id} ${event.timestamp} ${event.action} ${event.component} ${event.user} ${event.payload} ${event.classification}`.toLocaleLowerCase();
    return matchesFilter && text.includes(term);
  }); pageNumber = Math.min(pageNumber, Math.max(0, Math.ceil(filtered.length / PAGE_SIZE) - 1));
}
function renderTable(container, pagination) {
  clear(container); applyFilters();
  if (!filtered.length) { container.append(stateCard(rows.length ? 'No matching activity' : 'No activity recorded', rows.length ? 'Change your search or filter.' : 'Events will appear here when the system records activity.')); pagination.replaceChildren(); return; }
  const tableWrap = el('div', 'table-wrap'); const table = el('table', 'activity-table'); const thead = el('thead'); const header = el('tr'); ['Time', 'Event', 'Decision', 'Details'].forEach((name) => header.append(el('th', '', name))); thead.append(header); const tbody = el('tbody');
  const pageRows = filtered.slice(pageNumber * PAGE_SIZE, (pageNumber + 1) * PAGE_SIZE);
  pageRows.forEach((event) => {
    const tr = el('tr'); const timeCell = el('td', 'activity-time'); timeCell.append(timeElement(event.timestamp)); tr.append(timeCell, el('td', 'activity-event', event.action || 'Event description unavailable'));
    const label = decisionLabel(event); const decisionCell = el('td'); decisionCell.append(el('span', `decision-pill decision-${label.toLowerCase().replace(/\s+/g, '-')}`, label));
    const details = el('td', 'activity-details', `${event.component || 'System'} · ${event.user || 'Unknown operator'} · ${event.payload || 'No extra details'}`); tr.append(decisionCell, details); tbody.append(tr);
  }); table.append(thead, tbody); tableWrap.append(table); container.append(tableWrap);
  const totalPages = Math.ceil(filtered.length / PAGE_SIZE); const previous = el('button', 'button button-secondary pager-button', 'Previous'); previous.type = 'button'; previous.disabled = pageNumber === 0; previous.addEventListener('click', () => { pageNumber -= 1; renderTable(container, pagination); });
  const next = el('button', 'button button-secondary pager-button', 'Next'); next.type = 'button'; next.disabled = pageNumber >= totalPages - 1; next.addEventListener('click', () => { pageNumber += 1; renderTable(container, pagination); });
  const pageLabel = el('span', 'muted', `Page ${pageNumber + 1} of ${totalPages}`); pagination.replaceChildren(previous, pageLabel, next);
}

function makeIntegrityPanel() {
  const panel = el('section', 'integrity-panel card'); const title = el('h2', 'section-title', 'Audit log integrity'); title.append(tooltip('Audit log', 'A dated record of actions and decisions taken by the system.')); panel.append(title, el('p', 'muted', USE_MOCKS ? 'Demo check: the browser recomputes hashes for the sample log.' : 'Live check: the backend verifies the complete log.'));
  if (USE_MOCKS) panel.append(el('span', 'badge badge-demo audit-demo-label', 'DEMO VERIFICATION'));
  const verifyButton = el('button', 'button button-primary', 'Verify log now'); verifyButton.type = 'button'; const result = el('p', 'verify-result muted', 'The log has not been checked yet.'); result.setAttribute('role', 'status'); panel.append(verifyButton, result);
  const headRow = el('div', 'head-row'); const headLabel = el('span', 'head-label'); headLabel.append(document.createTextNode('Latest hash '), tooltip('Hash', 'A unique fingerprint of the log that changes if recorded details change.')); const hash = el('code', 'latest-hash', 'Loading…'); const copy = el('button', 'button button-secondary copy-hash', 'Copy'); copy.type = 'button'; copy.disabled = true; headRow.append(headLabel, hash, copy); panel.append(headRow, el('p', 'integrity-explain', 'Save this fingerprint somewhere separate from the computer. It can help reveal if someone later rewrites the log.'));
  copy.addEventListener('click', async () => { try { await navigator.clipboard.writeText(hash.textContent); toast('Hash copied.', 'success'); } catch { toast('Clipboard access was blocked by the browser.', 'error'); } });
  getAuditHead().then((head) => { hash.textContent = String(head.hash || 'Hash unavailable'); copy.disabled = !head.hash; }).catch((error) => { hash.textContent = 'Could not load hash'; toast(error.message, 'error'); });
  verifyButton.addEventListener('click', async () => {
    verifyButton.disabled = true; verifyButton.textContent = 'Checking…'; result.textContent = 'Checking the log…';
    try {
      const verdict = await verifyAudit();
      if (verdict.ok) result.textContent = `${USE_MOCKS ? 'Demo log is intact' : 'Log is intact'} — ${Number(verdict.count) || 0} entries checked.`;
      else { const problem = verdict.problems?.[0]; const id = problem?.id; const number = Number(String(id || '').match(/\d+/)?.[0]); result.textContent = `Log was changed at entry ${Number.isFinite(number) && number ? number : 'unknown'}.`; }
      result.className = `verify-result ${verdict.ok ? 'verify-ok' : 'verify-bad'}`;
    } catch (error) { result.textContent = error.message || 'The log could not be verified.'; result.className = 'verify-result verify-bad'; }
    finally { verifyButton.disabled = false; verifyButton.textContent = 'Verify log now'; }
  });
  return panel;
}

export async function renderActivity(root) {
  rows = []; filtered = []; pageNumber = 0; searchTerm = ''; decisionFilter = 'All';
  const header = el('header', 'page-heading'); const title = el('h1', '', 'Activity'); title.append(tooltip('Activity', 'A searchable record of important actions and decisions.')); header.append(el('p', 'eyebrow', 'WHAT THE SYSTEM HAS DONE'), title, el('p', 'muted', 'Search recent events, export a spreadsheet, and check whether the log still matches its fingerprints.')); root.append(header, makeIntegrityPanel());
  const controls = el('div', 'activity-controls'); const searchLabel = el('label', 'sr-only', 'Search activity'); searchLabel.htmlFor = 'activity-search'; const search = el('input', 'search-input'); search.id = 'activity-search'; search.type = 'search'; search.placeholder = 'Search event, person, details…'; search.setAttribute('aria-label', 'Search activity');
  const filterLabel = el('label', 'activity-filter-label'); filterLabel.append(document.createTextNode('Show ')); const filter = el('select', 'filter-select'); [['All', 'All'], ['Blocked', 'Blocked'], ['Approved', 'Approved'], ['Allowed', 'Allowed']].forEach(([label, value]) => filter.append(new Option(label, value))); filterLabel.append(filter);
  const exportButton = el('button', 'button button-secondary', 'Export CSV'); exportButton.type = 'button'; controls.append(searchLabel, search, filterLabel, exportButton); root.append(controls);
  const resultSummary = el('p', 'results-count', 'Loading activity…'); const table = el('div', 'activity-table-area'); const pagination = el('div', 'pagination'); root.append(resultSummary, table, pagination); table.append(stateCard('Loading activity', 'Getting the latest events.', 'loading'));
  search.addEventListener('input', () => { searchTerm = search.value; pageNumber = 0; renderTable(table, pagination); resultSummary.textContent = `${filtered.length} events`; });
  filter.addEventListener('change', () => { decisionFilter = filter.value; pageNumber = 0; renderTable(table, pagination); resultSummary.textContent = `${filtered.length} events`; });
  exportButton.addEventListener('click', () => { applyFilters(); downloadCsv(filtered); toast('CSV export is ready.', 'success'); });
  try { rows = await getAudit(500); if (!Array.isArray(rows)) throw new Error('The backend returned an unexpected event list.'); renderTable(table, pagination); resultSummary.textContent = `${filtered.length} events`; }
  catch (error) { clear(table); table.append(stateCard('Could not load activity', error.message || 'Check the connection and try again.', 'error', 'Try again', () => renderActivity(root))); pagination.replaceChildren(); resultSummary.textContent = 'Activity unavailable'; }
}
