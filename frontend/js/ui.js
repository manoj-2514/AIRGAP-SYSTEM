export function el(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined && text !== null) node.textContent = String(text);
  return node;
}
export function clear(node) { node.replaceChildren(); }
export function toast(message, tone = 'info') {
  try { if (localStorage.getItem('clarix.frontend.preferences.v1')) { const preferences = JSON.parse(localStorage.getItem('clarix.frontend.preferences.v1')); if (preferences.notifications === false) return; } } catch { /* use default notification behaviour */ }
  const region = document.querySelector('#toast-region');
  if (!region) return;
  const item = el('div', `toast toast-${tone}`, message); item.setAttribute('role', 'status'); region.append(item);
  window.setTimeout(() => { item.classList.add('toast-leave'); window.setTimeout(() => item.remove(), 250); }, 3600);
}
export function stateCard(title, description, kind = 'empty', actionLabel = '', onAction = null) {
  const box = el('div', `state-card state-${kind}`);
  box.append(el('span', 'state-symbol', kind === 'loading' ? '…' : kind === 'error' ? '!' : '○'), el('h3', '', title), el('p', 'muted', description));
  if (kind === 'empty') {
    const words = String(title).toLowerCase();
    const suggestion = /approval|attention|decision/.test(words) ? 'Ask the assistant to use a tool in Chat to create a request for review.'
      : /document/.test(words) ? 'Add a local document above, or check its file type and size.'
        : /passage|search|matching/.test(words) ? 'Try a shorter search or different words.'
          : /rule|policy/.test(words) ? 'Try changing the search, or reload to refresh the rules.'
            : /tool/.test(words) ? 'Reload the page to ask the backend for the available tools.'
              : /activity|event|security|connection/.test(words) ? 'Change the filter or create activity in Chat, then check again.'
                : 'Try again after using the related page, or refresh to check for new information.';
    box.append(el('p', 'state-suggestion', suggestion));
  }
  if (actionLabel && onAction) { const button = el('button', 'button button-secondary', actionLabel); button.type = 'button'; button.addEventListener('click', onAction); box.append(button); }
  return box;
}
export function tooltip(term, explanation) {
  const wrap = el('span', 'tooltip-wrap'); const trigger = el('button', 'tooltip-trigger', '?'); trigger.type = 'button'; trigger.setAttribute('aria-label', `${term}: ${explanation}`); trigger.setAttribute('aria-describedby', `tip-${term.toLowerCase().replace(/[^a-z0-9]+/g, '-')}`);
  const tip = el('span', 'tooltip-text', explanation); tip.id = trigger.getAttribute('aria-describedby'); tip.setAttribute('role', 'tooltip'); wrap.append(trigger, tip); return wrap;
}
export function countUp(node, value) {
  const target = Number(value); if (!Number.isFinite(target)) { node.textContent = '—'; return; }
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) { node.textContent = target.toLocaleString(); return; }
  const start = performance.now(); const duration = 600;
  function frame(now) { const p = Math.min(1, (now - start) / duration); node.textContent = Math.round(target * (1 - (1 - p) ** 3)).toLocaleString(); if (p < 1) requestAnimationFrame(frame); }
  requestAnimationFrame(frame);
}
