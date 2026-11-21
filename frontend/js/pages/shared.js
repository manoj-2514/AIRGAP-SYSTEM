import { el } from '../ui.js';
import { getIdentity } from '../auth.js';

export const text = (value) => value == null ? '—' : String(value);
export function shell(title, description) {
  const root = el('section', 'page-enter');
  const head = el('div', 'page-heading'); const h = el('h1', '', title); head.append(h);
  head.append(el('p', 'muted', description)); root.append(head); return root;
}
export function card(title, content = '') { const c = el('section', 'card phase-card'); c.append(el('h2', 'section-title', title)); if (content) c.append(el('p', 'muted', content)); return c; }
export function state(parent, message, kind = 'info') {
  const empty = kind === 'info' && /^(No\b|Nothing\b)/i.test(String(message));
  const box = el('div', `state-card state-${empty ? 'empty' : kind}`);
  box.append(el('span', 'state-symbol', empty ? '○' : kind === 'loading' ? '…' : kind === 'error' ? '!' : 'i'), el('p', '', message));
  if (empty) box.append(el('p', 'state-suggestion', 'Try another filter, or use the related page to create new activity.'));
  parent.replaceChildren(box);
}
export function safeError(parent, error) { state(parent, error?.message || 'This information could not be loaded. Try again.', 'error'); }
export function labeled(label, control, hint = '') { const wrap = el('label', 'field-label', label); wrap.append(control); if (hint) wrap.append(el('small', 'field-help', hint)); return wrap; }
export function button(label, action, style = 'button button-primary') { const b = el('button', style, label); b.type = 'button'; b.addEventListener('click', action); return b; }
export function badge(value, cls = '') { return el('span', `badge ${cls}`, text(value)); }
export function validText(value, max) { return typeof value === 'string' && value.trim().length > 0 && value.length <= max; }
export function canOperate() { const identity = getIdentity(); return !identity || ['admin', 'operator'].includes(identity.role); }
