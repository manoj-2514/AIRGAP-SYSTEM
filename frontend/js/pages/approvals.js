import { USE_MOCKS } from '../config.js';
import { getApprovals, resolveApproval, simulateApproval } from '../api.js';
import { el, clear, stateCard, toast, tooltip } from '../ui.js';
import { getPreferences } from '../preferences.js';
import { getIdentity } from '../auth.js';
import { timeElement } from '../time.js';

let countdownTimer = null;
function deadline(item) {
  if (typeof item.expiresAt === 'number') return item.expiresAt * 1000;
  if (typeof item.expiresAt === 'string' && Number.isFinite(Date.parse(item.expiresAt))) return Date.parse(item.expiresAt);
  const created = Date.parse(item.createdAt || ''); return Number.isFinite(created) ? created + 300000 : null;
}
function countdownText(item) {
  const end = deadline(item); if (end === null) return 'Expiry time was not included';
  const seconds = Math.max(0, Math.ceil((end - Date.now()) / 1000)); return seconds ? `Time left: ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}` : 'Review time expired';
}
function riskExplanation(item) {
  const cls = item.classification || 'unspecified'; const risk = item.risk || 'unknown';
  return `${risk} risk${cls !== 'unspecified' ? ` involving ${cls.toLowerCase()} information` : ''}. Review the action and resource before deciding.`;
}

function approvalCard(item, onResolve, canResolve) {
  const card = el('article', `approval-card${item.status !== 'PENDING' ? ' approval-history' : ''}`); const top = el('div', 'approval-top'); top.append(el('span', 'approval-id', item.id || 'Request ID unavailable'), el('span', `badge ${item.status === 'PENDING' ? 'badge-pending' : item.status === 'APPROVED' ? 'badge-enabled' : 'badge-disabled'}`, item.status || 'Status unavailable'));
  card.append(top, el('h2', '', item.action || 'Requested action not provided'), el('p', 'approval-risk', riskExplanation(item)));
  const meta = el('dl', 'approval-details');
  const entries = [['Tool', item.tool || 'Not specified'], ['Resource', item.resource || 'Not specified'], ['Requested by', item.requester || 'Not specified'], ['Policy', item.policyId || 'Not provided'], ['Reason', item.reason || 'Reason was not provided.']];
  entries.forEach(([key, value]) => { meta.append(el('dt', '', key), el('dd', '', value)); });
  meta.append(el('dt', '', 'Requested at')); const requested = el('dd'); requested.append(timeElement(item.requestedAt || item.createdAt)); meta.append(requested);
  if (item.resolvedBy) meta.append(el('dt', '', 'Resolved by'), el('dd', '', item.resolvedBy));
  if (item.resolvedAt) { meta.append(el('dt', '', 'Resolved at')); const resolved = el('dd'); resolved.append(timeElement(item.resolvedAt)); meta.append(resolved); }
  card.append(meta);
  if (item.status === 'PENDING' && canResolve) {
    const clock = el('p', 'approval-countdown', countdownText(item)); clock.dataset.expires = String(deadline(item) || ''); card.append(clock);
    const label = el('label', 'note-label', 'Optional note'); const note = el('textarea', 'approval-note'); note.rows = 2; note.maxLength = 300; note.placeholder = 'Add a short reason for your decision'; label.append(note); card.append(label);
    const buttons = el('div', 'approval-actions'); const approve = el('button', 'button button-primary', 'Approve'); approve.type = 'button'; approve.addEventListener('click', () => onResolve(item, 'APPROVED', note.value, approve, deny));
    const deny = el('button', 'button button-secondary deny-button', 'Deny'); deny.type = 'button'; deny.addEventListener('click', () => onResolve(item, 'DENIED', note.value, deny, approve)); buttons.append(approve, deny); card.append(buttons);
  } else if (item.status === 'PENDING') card.append(el('p', 'approval-note-result', 'Your role can review this request but cannot approve or deny it.'));
  else if (item.note) card.append(el('p', 'approval-note-result', `Operator note: ${item.note}`));
  return card;
}

export async function renderApprovals(root) {
  const canResolve = ['admin', 'operator'].includes(getIdentity()?.role) || !getIdentity();
  if (countdownTimer !== null) { window.clearInterval(countdownTimer); countdownTimer = null; }
  const header = el('header', 'page-heading'); const title = el('h1', '', 'Approvals'); title.append(tooltip('Approval', 'A pause that lets a person review a risky action before it continues.')); header.append(el('p', 'eyebrow', 'A PERSON MAKES THE FINAL CALL'), title, el('p', 'muted', 'Review what the assistant wants to do before you allow it to continue.')); root.append(header);
  const toolbar = el('div', 'approval-toolbar'); if (USE_MOCKS && canResolve && getPreferences().presentationDemoButtons) { const demo = el('button', 'button button-secondary', 'Create demo request'); demo.type = 'button'; demo.addEventListener('click', async () => { demo.disabled = true; try { await simulateApproval(); toast('Demo request created.', 'success'); await renderApprovals(root); } catch (error) { toast(error.message, 'error'); demo.disabled = false; } }); toolbar.append(demo); } root.append(toolbar);
  const pendingTitle = el('h2', 'section-title', 'Waiting for your decision'); const pendingList = el('div', 'approval-grid'); const historyTitle = el('h2', 'section-title history-title', 'Past decisions'); const history = el('div', 'approval-grid'); root.append(pendingTitle, pendingList, historyTitle, history);
  pendingList.append(stateCard('Loading requests', 'Checking what needs review.', 'loading'));
  try {
    const items = await getApprovals(); if (!Array.isArray(items)) throw new Error('The backend returned an unexpected approval list.');
    const draw = () => { clear(pendingList); clear(history); const pending = items.filter((item) => item.status === 'PENDING'); const done = items.filter((item) => item.status !== 'PENDING');
      if (!pending.length) pendingList.append(stateCard('Nothing needs your attention.', 'There are no pending requests right now.'));
      pending.forEach((item) => pendingList.append(approvalCard(item, async (approval, decision, note, clicked, other) => {
        const verb = decision === 'APPROVED' ? 'approve' : 'deny'; if (!window.confirm(`Are you sure you want to ${verb} ${approval.id}?`)) return;
        clicked.disabled = true; other.disabled = true;
        try { const updated = await resolveApproval(approval.id, decision, note.trim()); Object.assign(approval, updated); toast(`${approval.id} ${decision === 'APPROVED' ? 'approved' : 'denied'}.`, decision === 'APPROVED' ? 'success' : 'warning'); draw(); }
        catch (error) { toast(error.message || 'The decision could not be saved.', 'error'); clicked.disabled = false; other.disabled = false; }
      }, canResolve)));
      historyTitle.hidden = done.length === 0; done.forEach((item) => history.append(approvalCard(item, () => {}, false)));
    };
    draw(); countdownTimer = window.setInterval(() => { if (!pendingList.isConnected) { window.clearInterval(countdownTimer); countdownTimer = null; return; } pendingList.querySelectorAll('.approval-countdown').forEach((node) => { const end = Number(node.dataset.expires); if (!Number.isFinite(end) || !end) return; const seconds = Math.max(0, Math.ceil((end - Date.now()) / 1000)); node.textContent = seconds ? `Time left: ${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, '0')}` : 'Review time expired'; }); }, 1000);
  } catch (error) { clear(pendingList); pendingList.append(stateCard('Could not load approvals', error.message || 'Check the connection and try again.', 'error', 'Try again', () => renderApprovals(root))); historyTitle.hidden = true; }
}
