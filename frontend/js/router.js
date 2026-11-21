import { USE_MOCKS } from './config.js';
import { setUnauthorizedHandler } from './api.js';
import { logout, getIdentity, getToken } from './auth.js';
import { el, toast, stateCard } from './ui.js';
import { renderOverview } from './pages/overview.js';
import { renderPolicies } from './pages/policies.js';
import { renderChat } from './pages/chat.js';
import { renderApprovals } from './pages/approvals.js';
import { renderActivity } from './pages/activity.js';
import { renderDocuments } from './pages/documents.js';
import { renderSecurityMonitor } from './pages/security-monitor.js';
import { renderPromptInjection } from './pages/prompt-injection.js';
import { renderTaint } from './pages/taint.js';
import { renderAirGap } from './pages/air-gap.js';
import { renderToolPermissions } from './pages/tool-permissions.js';
import { renderLocalTools } from './pages/local-tools.js';
import { renderModel } from './pages/model.js';
import { renderHealth } from './pages/health.js';
import { renderSettings } from './pages/settings.js';
import { renderArchitecture } from './pages/architecture.js';
import { applyPageHelp } from './help-text.js';
import { maybeStartFirstVisitTour } from './tour.js';

const page = document.querySelector('#page');
const names = { overview: 'Overview', policies: 'Rules', chat: 'AI Chat', approvals: 'Approvals', activity: 'Activity', documents: 'Documents', 'security-monitor': 'Security Monitor', 'prompt-injection': 'Prompt Injection', taint: 'Data Taint', 'air-gap': 'Air-Gap', 'tool-permissions': 'Tool Permissions', 'local-tools': 'Local Tools', model: 'AI Model', health: 'Health', settings: 'Settings', architecture: 'Architecture' };
const roleRank = { viewer: 0, operator: 1, admin: 2 };
const routeMinimum = { chat: 'operator', 'tool-permissions': 'admin', 'local-tools': 'operator' };
function currentRole() { return getIdentity()?.role || (USE_MOCKS ? 'admin' : 'viewer'); }
function mayUse(minimum) { return (roleRank[currentRole()] ?? -1) >= (roleRank[minimum] ?? 99); }

function setActive(route) {
  document.querySelectorAll('[data-route]').forEach((link) => {
    const active = link.dataset.route === route;
    link.classList.toggle('active', active);
    if (active) link.setAttribute('aria-current', 'page'); else link.removeAttribute('aria-current');
  });
  document.querySelector('#breadcrumb').textContent = names[route] || 'Overview';
}

function comingSoon(route) {
  const section = el('section', 'coming-page card page-enter'); section.append(el('span', 'coming-icon', '✦'), el('p', 'eyebrow', 'COMING IN THE NEXT STEP'), el('h1', '', `${names[route] || 'This page'} is on its way`), el('p', 'muted', 'This part of the console has not been built yet. For now, you can review the system overview and its rules.'));
  const nav = el('div', 'button-row');
  for (const [label, hash] of [['Go to overview', '#/overview'], ['Review rules', '#/policies']]) { const a = el('a', 'button button-secondary', label); a.href = hash; nav.append(a); }
  section.append(nav); return section;
}

async function render() {
  const route = location.hash.replace(/^#\/?/, '') || 'overview'; setActive(route); page.classList.remove('page-enter'); void page.offsetWidth; page.classList.add('page-enter');
  page.replaceChildren();
  if (routeMinimum[route] && !mayUse(routeMinimum[route])) {
    page.append(stateCard('This page is read-only for your role', `Your ${currentRole()} account cannot use this page. Contact an administrator if you need access.`, 'error'));
    applyPageHelp(page, route);
    page.focus({ preventScroll: true }); return;
  }
  if (route === 'overview') await renderOverview(page);
  else if (route === 'policies') await renderPolicies(page);
  else if (route === 'chat') await renderChat(page);
  else if (route === 'approvals') await renderApprovals(page);
  else if (route === 'activity') await renderActivity(page);
  else if (route === 'documents') await renderDocuments(page);
  else if (route === 'security-monitor') await renderSecurityMonitor(page);
  else if (route === 'prompt-injection') await renderPromptInjection(page);
  else if (route === 'taint') page.append(renderTaint(page));
  else if (route === 'air-gap') await renderAirGap(page);
  else if (route === 'tool-permissions') await renderToolPermissions(page);
  else if (route === 'local-tools') await renderLocalTools(page);
  else if (route === 'model') await renderModel(page);
  else if (route === 'health') await renderHealth(page);
  else if (route === 'settings') await renderSettings(page);
  else if (route === 'architecture') page.append(renderArchitecture(page));
  else page.append(comingSoon(route));
  applyPageHelp(page, route);
  page.focus({ preventScroll: true });
}

if (document.body.classList.contains('console-body')) {
  if (!USE_MOCKS && (!sessionStorage.getItem('clarix-live-session') || !getToken() || !getIdentity())) { window.location.replace('login.html'); }
  else {
  document.querySelector('#mode-label').textContent = USE_MOCKS ? 'Demo workspace' : 'Live workspace';
  const identity = getIdentity();
  if (identity) { document.querySelector('#operator-name').textContent = identity.name; document.querySelector('#mode-label').textContent = `${identity.role} · ${USE_MOCKS ? 'Demo' : 'Live'}`; }
  const avatar = document.querySelector('.operator-avatar');
  if (avatar) avatar.textContent = String(identity?.name || identity?.role || 'Operator').trim().charAt(0).toLocaleUpperCase() || 'O';
  document.querySelector('#mode-badge').hidden = !USE_MOCKS;
  const notice = document.querySelector('#demo-banner');
  const dismissed = USE_MOCKS && sessionStorage.getItem('clarix-demo-dismissed') === '1';
  notice.hidden = !USE_MOCKS || dismissed;
  document.querySelector('#dismiss-demo').addEventListener('click', () => { notice.hidden = true; sessionStorage.setItem('clarix-demo-dismissed', '1'); });
  document.querySelector('#logout-button').addEventListener('click', logout);
  document.querySelectorAll('[data-min-role]').forEach((link) => { link.hidden = !mayUse(link.dataset.minRole); });
  document.querySelector('#menu-button').addEventListener('click', () => document.querySelector('#sidebar').classList.toggle('sidebar-open'));
  document.querySelectorAll('[data-route]').forEach((link) => link.addEventListener('click', () => document.querySelector('#sidebar').classList.remove('sidebar-open')));
  setUnauthorizedHandler(() => { sessionStorage.removeItem('clarix-live-session'); logout(); });
  window.addEventListener('hashchange', () => { render().catch((error) => toast(error.message, 'error')); });
  render().then(() => maybeStartFirstVisitTour()).catch((error) => toast(error.message, 'error'));
  }
}
