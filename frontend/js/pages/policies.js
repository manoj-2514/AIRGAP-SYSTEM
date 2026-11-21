import { getPolicies, updatePolicy } from '../api.js';
import { el, clear, stateCard, toast } from '../ui.js';
import { getIdentity } from '../auth.js';
import { timeElement } from '../time.js';

function ruleCard(policy, onChange, canManage) {
  const card = el('article', `policy-card${policy.enabled ? '' : ' policy-disabled'}`); const top = el('div', 'policy-top');
  const id = el('span', 'policy-id', policy.id); const status = el('span', `badge ${policy.enabled ? 'badge-enabled' : 'badge-disabled'}`, policy.enabled ? 'Enabled' : 'Disabled'); top.append(id, status);
  const title = el('h2', '', policy.name); const category = el('span', 'category-pill', policy.category); const description = el('p', 'policy-description', policy.description || 'No description has been supplied.');
  const listTitle = el('h3', 'rule-list-title', 'What this rule does'); const list = el('ul', 'rule-list');
  (Array.isArray(policy.rules) ? policy.rules : []).forEach((rule) => list.append(el('li', '', rule)));
  if (!list.children.length) list.append(el('li', 'muted', 'No individual rule details are available.'));
  const foot = el('div', 'policy-foot'); const updated = el('span'); updated.append(document.createTextNode('Updated '), timeElement(policy.lastModified)); foot.append(el('span', '', `${Number(policy.enforcements) || 0} recorded checks`), updated);
  const toggle = el('button', `button ${policy.enabled ? 'button-secondary' : 'button-primary'} policy-toggle`, policy.enabled ? 'Turn off' : 'Turn on'); toggle.type = 'button'; toggle.disabled = !canManage; toggle.setAttribute('aria-label', `${policy.enabled ? 'Disable' : 'Enable'} ${policy.name}`); toggle.addEventListener('click', () => onChange(policy));
  card.append(top, title, category, description, listTitle, list, foot, toggle); return card;
}

export async function renderPolicies(root) {
  const canManage = getIdentity()?.role === 'admin' || !getIdentity();
  clear(root); const header = el('header', 'page-heading'); header.append(el('p', 'eyebrow', 'HOW THE ASSISTANT IS GUIDED'), el('h1', '', 'Rules'), el('p', 'muted', 'These rules set boundaries for the assistant and its tools. Changes apply to the backend in live mode.')); root.append(header);
  const toolbar = el('div', 'policy-toolbar'); const label = el('label', 'sr-only', 'Search rules'); label.htmlFor = 'policy-search'; const search = el('input', 'search-input'); search.id = 'policy-search'; search.type = 'search'; search.placeholder = 'Search rules by name, category, or description'; search.autocomplete = 'off'; search.setAttribute('aria-label', 'Search rules'); toolbar.append(label, search); root.append(toolbar);
  if (!canManage) header.append(el('p', 'muted', 'Read-only view: an admin role is required to change rules.'));
  const summary = el('p', 'results-count', 'Loading rules…'); root.append(summary); const grid = el('div', 'policy-grid'); root.append(grid); grid.append(stateCard('Loading rules', 'Getting the rule list.', 'loading'));
  let rows = [];
  const draw = () => { clear(grid); const term = search.value.trim().toLocaleLowerCase(); const visible = rows.filter((p) => `${p.id} ${p.name} ${p.category} ${p.description}`.toLocaleLowerCase().includes(term)); summary.textContent = `${visible.length} ${visible.length === 1 ? 'rule' : 'rules'}`;
    if (!visible.length) { grid.append(stateCard(rows.length ? 'No matching rules' : 'No rules available', rows.length ? 'Try a different search.' : 'The backend returned an empty rule list.')); return; }
    visible.forEach((policy) => grid.append(ruleCard(policy, async (item) => {
      const next = !item.enabled;
      if (item.enabled && !window.confirm(`Turn off “${item.name}”? This may reduce the protection it provides.`)) return;
      const button = Array.from(grid.querySelectorAll('.policy-toggle')).find((candidate) => candidate.getAttribute('aria-label') === `${item.enabled ? 'Disable' : 'Enable'} ${item.name}`); if (button) { button.disabled = true; button.textContent = 'Saving…'; }
      try { const updated = await updatePolicy(item.id, next); rows = rows.map((p) => p.id === updated.id ? { ...p, ...updated } : p); toast(`${item.id} ${next ? 'turned on' : 'turned off'}.`, next ? 'success' : 'warning'); draw(); }
      catch (error) { toast(error.message || 'Could not save this rule.', 'error'); if (button) { button.disabled = false; button.textContent = item.enabled ? 'Turn off' : 'Turn on'; } }
    }, canManage)));
  };
  search.addEventListener('input', draw);
  try { rows = await getPolicies(); if (!Array.isArray(rows)) throw new Error('The backend returned an unexpected rule list.'); draw(); }
  catch (error) { clear(grid); grid.append(stateCard('Could not load rules', error.message || 'Check the connection and try again.', 'error', 'Try again', () => renderPolicies(root))); summary.textContent = 'Rules unavailable'; }
}
