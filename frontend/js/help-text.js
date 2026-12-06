import { el } from './ui.js';

export const TERM_HELP = {
  'taint label': 'A label that follows information and records where it came from and how sensitive it is.',
  policy: 'A rule that tells Clarix what the assistant or a tool may do.',
  approval: 'A pause where a person reviews an action before it continues.',
  'hash chain': 'A sequence of linked fingerprints. Changing an earlier record changes the fingerprints after it.',
  'air-gap': 'A setup intended to keep a computer disconnected from outside networks. The operating system must enforce the isolation.',
  'prompt injection': 'Text that tries to make an AI ignore its instructions or take an unsafe action.',
  RAG: 'Document search that finds relevant local passages for the assistant to use.'
};

export const PAGE_HELP = {
  overview: { title: 'Overview', subtitle: 'See recent activity, safety checks, and requests that need review.', help: 'This page summarizes what Clarix has checked and what may need your attention. Demo values are examples, not live measurements.', terms: ['policy', 'approval'] },
  policies: { title: 'Rules', subtitle: 'Review the rules that set boundaries for the assistant and its tools.', help: 'Each rule describes a limit the backend checks. In live mode, changing a rule requires an administrator.', terms: ['policy'] },
  chat: { title: 'AI Chat', subtitle: 'Ask the assistant a question or request it to use an available local tool.', help: 'The backend checks each request before model or tool work. Some requests can be stopped or held for a person to review.', terms: ['prompt injection', 'approval'] },
  approvals: { title: 'Approvals', subtitle: 'Review actions that are waiting for a person to decide.', help: 'Read what the assistant wants to do and why it was paused. Approving may let the action continue; denying stops it.', terms: ['approval', 'policy'] },
  activity: { title: 'Activity', subtitle: 'Search recorded actions and check whether the audit log has changed.', help: 'The audit log records important actions and decisions. A hash chain links records so later changes can be detected.', terms: ['hash chain'] },
  documents: { title: 'Documents', subtitle: 'Add local files and search the passages Clarix has indexed.', help: 'Document search retrieves matching passages for the assistant. An administrator can delete an indexed document; this removes its searchable text and pending approvals but keeps audit history.', terms: ['RAG'] },
  'security-monitor': { title: 'Security Monitor', subtitle: 'Review recent requests that passed checks or were stopped.', help: 'The chart groups allowed and blocked events by hour. The list below shows recent recorded checks.', terms: ['policy'] },
  'prompt-injection': { title: 'Prompt Injection', subtitle: 'Review suspicious text and check a message with the security scanner.', help: 'The scanner looks for text that may try to override instructions or cause an unsafe action. Demo mode uses a sample heuristic.', terms: ['prompt injection'] },
  taint: { title: 'Data Taint', subtitle: 'See how sensitivity labels follow information through an action.', help: 'Clarix labels data by its source and sensitivity. A tool check can use those labels to stop information from going somewhere unsafe.', terms: ['taint label', 'policy'] },
  'air-gap': { title: 'Air-Gap', subtitle: 'Review network isolation status and check whether a connection rule would block an address.', help: 'This page reports what the backend can observe and test. Real network isolation must be enforced by the operating system.', terms: ['air-gap'] },
  'tool-permissions': { title: 'Tool Permissions', subtitle: 'Review and change what each local tool is allowed to do.', help: 'A tool gets only the access level configured for it. Higher access can increase risk and may need confirmation.', terms: ['policy'] },
  'local-tools': { title: 'Local Tools', subtitle: 'Run an available local tool and review its result and checks.', help: 'Tool requests go through backend permission and safety checks. Some actions may wait for approval before continuing.', terms: ['approval', 'policy'] },
  model: { title: 'AI Model', subtitle: 'Check the local model service and run a short benchmark.', help: 'Clarix sends model requests through the backend. The browser does not contact the model service directly.', terms: [] },
  health: { title: 'Health', subtitle: 'Check the reported status of backend services and recent measurements.', help: 'These readings show what the backend reports at the time of the request. A reported status is not a guarantee that the host is isolated.', terms: ['air-gap'] },
  settings: { title: 'Settings', subtitle: 'Choose display preferences and review backend and alert status.', help: 'These preferences affect the browser interface. Network isolation is enforced by operating-system controls, not by this page.', terms: ['air-gap'] },
  architecture: { title: 'Architecture', subtitle: 'Follow a request through the browser, backend checks, and local services.', help: 'The diagram summarizes the components used by the backend. It is a guide to the request flow, not a live system trace.', terms: ['policy', 'taint label', 'approval', 'hash chain', 'RAG'] }
};

export function applyPageHelp(host, route) {
  const info = PAGE_HELP[route] || { title: 'Clarix', subtitle: 'Explore this part of the Clarix console.', help: 'Use the sidebar to open a console page. Each page describes one part of the local assistant and its security checks.', terms: [] };
  let heading = host.querySelector('.page-heading');
  let title = heading?.querySelector('h1');
  if (!heading || !title) {
    heading = el('header', 'page-heading');
    title = el('h1', '', info.title);
    heading.append(title);
    host.prepend(heading);
  }
  let subtitle = heading.querySelector('.page-subtitle') || Array.from(heading.querySelectorAll('p')).find((node) => node.classList.contains('muted'));
  if (!subtitle) { subtitle = el('p', 'muted page-subtitle'); heading.append(subtitle); }
  subtitle.classList.add('page-subtitle');
  subtitle.textContent = `What is this page? ${info.subtitle}`;

  const panelId = `page-help-${String(route).replace(/[^a-z0-9-]/gi, '-')}`;
  const toggle = el('button', 'help-tip page-help-toggle', '?');
  toggle.type = 'button'; toggle.setAttribute('aria-label', `What is this page? ${info.help}`);
  toggle.setAttribute('aria-expanded', 'false'); toggle.setAttribute('aria-controls', panelId);
  const panel = el('div', 'page-help-panel'); panel.id = panelId; panel.hidden = true; panel.setAttribute('role', 'note');
  panel.append(el('p', '', info.help));
  if (info.terms?.length) {
    const terms = el('div', 'page-help-terms');
    info.terms.forEach((term) => {
      const item = el('span', 'page-help-term'); item.append(el('span', '', `${term} `));
      const tip = el('button', 'term-help-trigger', '?'); tip.type = 'button'; tip.title = TERM_HELP[term]; tip.setAttribute('aria-label', `${term}: ${TERM_HELP[term]}`); item.append(tip); terms.append(item);
    });
    panel.append(terms);
  }
  title.after(toggle);
  heading.append(panel);
  toggle.addEventListener('click', () => {
    const open = toggle.getAttribute('aria-expanded') === 'true';
    toggle.setAttribute('aria-expanded', String(!open)); panel.hidden = open;
  });
  toggle.addEventListener('keydown', (event) => {
    if (event.key === 'Escape' && !panel.hidden) { panel.hidden = true; toggle.setAttribute('aria-expanded', 'false'); toggle.focus(); }
  });
}
