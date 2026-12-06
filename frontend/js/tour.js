import { el } from './ui.js';

const TOUR_KEY = 'clarix.tourDone';
const steps = [
  { title: 'Welcome to Clarix', text: 'Clarix is a local AI assistant with checks that help keep its actions within your rules.', route: 'overview' },
  { title: 'AI Chat', text: 'Ask a question or request a local tool. Clarix checks each request before it continues. Admins can remove old indexed files from Documents.', route: 'chat' },
  { title: 'Approvals', text: 'When an action needs a person to decide, review it here and choose Approve or Deny.', route: 'approvals' },
  { title: 'Activity', text: 'See recorded actions and decisions. You can check whether the audit log has changed.', route: 'activity' },
  { title: 'Rules and Air-Gap', text: 'Rules set limits for the assistant. Air-Gap shows the reported network posture; the operating system enforces real isolation.', route: 'policies', secondRoute: 'air-gap' }
];

let overlay = null;
let activeIndex = 0;
let returnFocus = null;
let dismissedThisLoad = false;

function tourDone() {
  try { return localStorage.getItem(TOUR_KEY) === '1'; } catch { return dismissedThisLoad; }
}

function markDone() {
  dismissedThisLoad = true;
  try { localStorage.setItem(TOUR_KEY, '1'); } catch { /* Tour still closes for this page load. */ }
}

function closeTour(done = true) {
  if (!overlay) return;
  const dialog = overlay;
  overlay = null;
  if (done) markDone();
  document.removeEventListener('keydown', onKeyDown);
  dialog.remove();
  if (returnFocus?.isConnected) returnFocus.focus();
  else document.querySelector('#page')?.focus({ preventScroll: true });
}

function onKeyDown(event) {
  if (!overlay) return;
  if (event.key === 'Escape') { event.preventDefault(); closeTour(true); return; }
  if (event.key !== 'Tab') return;
  const items = Array.from(overlay.querySelectorAll('button:not([disabled]), a[href]'));
  if (!items.length) return;
  const first = items[0], last = items[items.length - 1];
  if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
  else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
}

function showStep() {
  if (!overlay) return;
  const step = steps[activeIndex];
  if (step.route && location.hash !== `#/${step.route}`) location.hash = `#/${step.route}`;
  overlay.replaceChildren();
  const dialog = el('section', 'tour-dialog'); dialog.setAttribute('role', 'dialog'); dialog.setAttribute('aria-modal', 'true'); dialog.setAttribute('aria-labelledby', 'tour-title'); dialog.setAttribute('aria-describedby', 'tour-description'); dialog.tabIndex = -1;
  const top = el('div', 'tour-top'); top.append(el('p', 'eyebrow', `FIRST VISIT · STEP ${activeIndex + 1} OF ${steps.length}`));
  const close = el('button', 'icon-button tour-close', '×'); close.type = 'button'; close.setAttribute('aria-label', 'Close tour'); close.addEventListener('click', () => closeTour(true)); top.append(close);
  const title = el('h2', '', step.title); title.id = 'tour-title';
  const description = el('p', 'tour-copy', step.text); description.id = 'tour-description';
  dialog.append(top, title, description);
  if (step.secondRoute) {
    const link = el('a', 'button button-secondary tour-airgap-link', 'Also see Air-Gap'); link.href = '#/air-gap'; link.addEventListener('click', () => { activeIndex = steps.length - 1; }); dialog.append(link);
  }
  const actions = el('div', 'tour-actions');
  const back = el('button', 'button button-secondary', 'Back'); back.type = 'button'; back.disabled = activeIndex === 0; back.addEventListener('click', () => { if (activeIndex > 0) { activeIndex -= 1; showStep(); } });
  const skip = el('button', 'button button-secondary', 'Skip'); skip.type = 'button'; skip.addEventListener('click', () => closeTour(true));
  const next = el('button', 'button button-primary', activeIndex === steps.length - 1 ? 'Finish' : 'Next'); next.type = 'button'; next.addEventListener('click', () => { if (activeIndex === steps.length - 1) closeTour(true); else { activeIndex += 1; showStep(); } });
  actions.append(back, skip, next); dialog.append(actions); overlay.append(dialog); next.focus();
}

export function maybeStartFirstVisitTour() {
  if (!tourDone()) startTour();
}

export function startTour() {
  if (overlay) return;
  returnFocus = document.activeElement;
  activeIndex = 0;
  overlay = el('div', 'tour-backdrop');
  overlay.addEventListener('click', (event) => { if (event.target === overlay) closeTour(true); });
  document.body.append(overlay);
  document.addEventListener('keydown', onKeyDown);
  showStep();
}
