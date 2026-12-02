import { getOllamaStatus, getApprovals, sendChat } from '../api.js';
import { el, clear, stateCard, toast, tooltip } from '../ui.js';

const MAX_MESSAGE = 2000;
let messages = [];
let busy = false;
let approvalPollTimer = null;
let approvalPollInFlight = false;

function approvalIds(message) {
  const ids = message?.meta?.approvalIds || (message?.meta?.approvalId ? [message.meta.approvalId] : []);
  return Array.isArray(ids) ? ids : [];
}

function getSessionId() {
  const key = 'clarix-chat-session-v1';
  try {
    let id = sessionStorage.getItem(key);
    if (!id) { id = globalThis.crypto?.randomUUID?.() || `s${Date.now().toString(36)}${Math.random().toString(36).slice(2, 12)}`; sessionStorage.setItem(key, id); }
    return id;
  } catch { return `s${Date.now().toString(36)}${Math.random().toString(36).slice(2, 12)}`; }
}

function addCitedText(parent, text) {
  const expression = /(\[\d{1,2}\])/g; let start = 0; let match;
  while ((match = expression.exec(text)) !== null) {
    if (match.index > start) parent.append(document.createTextNode(text.slice(start, match.index)));
    const chip = el('span', 'citation-chip', match[0]); chip.setAttribute('aria-label', `Source citation ${match[0]}`); parent.append(chip); start = expression.lastIndex;
  }
  if (start < text.length) parent.append(document.createTextNode(text.slice(start)));
}

function renderMessage(message) {
  const isUser = message.role === 'user'; const row = el('article', `chat-message ${isUser ? 'chat-user' : 'chat-assistant'}`);
  row.append(el('span', 'chat-role', isUser ? 'You' : 'Assistant'));
  const bubble = el('div', `chat-bubble ${isUser ? 'bubble-user' : 'bubble-assistant'}`);
  if (!isUser && message.meta?.approvalStatus) {
    const approved = message.meta.approvalStatus === 'APPROVED';
    bubble.append(el('div', `chat-decision ${approved ? 'decision-review' : 'decision-block'}`, approved ? 'Operator approved' : 'Request denied'));
    const body = el('p', 'chat-message-text'); body.textContent = message.text || (approved ? 'Approval completed without a returned result.' : 'The operator denied this request.'); bubble.append(body);
    row.append(bubble); return row;
  }
  if (!isUser && message.meta?.decision === 'REQUIRE_APPROVAL' && approvalIds(message).length) {
    const notice = el('div', 'chat-decision decision-review'); notice.append(el('b', '', 'Needs operator review')); bubble.append(notice);
    const action = message.meta.pendingAction || 'continuing with this request';
    bubble.append(el('p', 'chat-message-text', `Waiting for approval before ${action}.`));
    row.append(bubble); return row;
  }
  const body = el('p', 'chat-message-text'); addCitedText(body, String(message.text || '')); bubble.append(body);
  if (!isUser && message.meta) {
    const decision = message.meta.decision; const badgeText = decision === 'BLOCK' ? 'Stopped for safety' : decision === 'REQUIRE_APPROVAL' ? 'Needs operator review' : '';
    if (badgeText) { const explanation = decision === 'BLOCK' ? 'This request was stopped before a model response or tool action.' : 'This request is paused until an operator reviews it.'; const badge = el('div', `chat-decision ${decision === 'BLOCK' ? 'decision-block' : 'decision-review'}`); badge.append(el('b', '', badgeText), el('span', '', explanation)); bubble.append(badge); }
    const details = el('details', 'checked-panel'); const summary = el('summary', '', 'How was this checked?'); const content = el('div', 'checked-content');
    const overview = el('p', 'checked-fact'); overview.append(el('b', '', 'Decision: '), el('span', '', decision === 'ALLOW' ? 'Allowed' : decision === 'BLOCK' ? 'Stopped' : 'Waiting for operator review')); content.append(overview);
    if (message.meta.risk) { const risk = el('p', 'checked-fact'); risk.append(el('b', '', 'Risk level: '), el('span', '', message.meta.risk)); content.append(risk); }
    const reasons = Array.isArray(message.meta.reasons) ? message.meta.reasons : [];
    content.append(el('h4', '', 'Why')); if (reasons.length) { const list = el('ul', 'plain-list'); reasons.forEach((reason) => list.append(el('li', '', reason))); content.append(list); } else content.append(el('p', 'muted', 'No additional reason was returned.'));
    const trace = Array.isArray(message.meta.trace) ? message.meta.trace : [];
    content.append(el('h4', '', 'Checks performed')); if (trace.length) { const steps = el('ol', 'trace-list'); trace.forEach((step) => { const item = el('li', ''); item.append(el('span', '', step.step || 'Check'), el('small', '', step.ok === false ? 'Needs attention' : 'Done')); steps.append(item); }); content.append(steps); } else content.append(el('p', 'muted', 'The backend did not include check details.'));
    const sources = Array.isArray(message.meta.sources) ? message.meta.sources : [];
    if (sources.length) { content.append(el('h4', '', 'Sources')); const sourceList = el('div', 'source-list'); sources.forEach((source) => { const item = el('div', 'source-item'); item.append(el('span', 'citation-chip', `[${source.n}]`), el('b', '', source.doc || 'Document'), el('span', 'muted', source.locator || `Page ${source.page ?? 'unknown'}`), el('span', 'classification-chip', source.classification || 'Classification unavailable')); if (source.snippet) item.append(el('p', '', source.snippet)); sourceList.append(item); }); content.append(sourceList); }
    details.append(summary, content); bubble.append(details);
  }
  row.append(bubble); return row;
}

function watchApprovals(feed) {
  if (approvalPollTimer !== null) { window.clearInterval(approvalPollTimer); approvalPollTimer = null; }
  if (!messages.some((message) => message.meta?.decision === 'REQUIRE_APPROVAL' && approvalIds(message).length && !message.meta.approvalStatus)) return;
  const poll = async () => {
    if (!feed.isConnected) { window.clearInterval(approvalPollTimer); approvalPollTimer = null; return; }
    if (approvalPollInFlight) return;
    approvalPollInFlight = true;
    try {
      const records = await getApprovals();
      let changed = false;
      for (const message of messages) {
        if (message.meta?.decision !== 'REQUIRE_APPROVAL' || message.meta.approvalStatus) continue;
        const linked = approvalIds(message).map((id) => records.find((record) => record.id === id)).filter(Boolean);
        if (!linked.length || linked.some((record) => record.status === 'PENDING')) continue;
        const denied = linked.some((record) => record.status !== 'APPROVED');
        message.meta.approvalStatus = denied ? 'DENIED' : 'APPROVED';
        message.text = denied ? 'The operator denied this request.' : linked.map((record) => record.result).filter(Boolean).join('\n') || 'Approval completed without a returned result.';
        changed = true;
      }
      if (changed) paintMessages(feed);
      if (!messages.some((message) => message.meta?.decision === 'REQUIRE_APPROVAL' && approvalIds(message).length && !message.meta.approvalStatus)) {
        window.clearInterval(approvalPollTimer); approvalPollTimer = null;
      }
    } catch { /* Keep waiting; the page will retry while it remains open. */ }
    finally { approvalPollInFlight = false; }
  };
  poll();
  approvalPollTimer = window.setInterval(poll, 1500);
}

function typingBubble() {
  const row = el('article', 'chat-message chat-assistant typing-row'); row.append(el('span', 'chat-role', 'Assistant is thinking'));
  const bubble = el('div', 'chat-bubble bubble-assistant typing-bubble'); const dots = el('span', 'typing-dots'); dots.setAttribute('aria-label', 'Waiting for the assistant'); for (let i = 0; i < 3; i += 1) dots.append(el('i', '')); bubble.append(dots); row.append(bubble); return row;
}

function paintMessages(feed) { clear(feed); if (!messages.length) feed.append(stateCard('Ask a question to get started', 'Your request is sent to the local assistant. Type a slash command such as /rag list to use document tools.', 'empty')); messages.forEach((message) => feed.append(renderMessage(message))); }

export async function renderChat(root) {
  busy = false;
  const header = el('header', 'page-heading'); const eyebrow = el('p', 'eyebrow', 'ASK YOUR LOCAL ASSISTANT'); const h1 = el('h1', '', 'AI Chat'); h1.append(tooltip('Local model', 'The assistant uses a model provided by the local Ollama service.')); header.append(eyebrow, h1, el('p', 'muted', 'Ask a question or use a document command. Replies and safety checks are shown below.')); root.append(header);
  const status = el('div', 'model-status status-loading', 'Checking local model…'); status.setAttribute('role', 'status'); root.append(status);
  const card = el('section', 'chat-card'); const feed = el('div', 'chat-feed'); feed.setAttribute('role', 'log'); feed.setAttribute('aria-label', 'Conversation'); feed.setAttribute('aria-live', 'polite'); paintMessages(feed); watchApprovals(feed);
  const form = el('form', 'chat-form'); const label = el('label', 'chat-label', 'Your message'); label.htmlFor = 'chat-input'; const textarea = el('textarea', 'chat-input'); textarea.id = 'chat-input'; textarea.name = 'message'; textarea.maxLength = MAX_MESSAGE; textarea.rows = 3; textarea.placeholder = 'Type your message, or / for a document command…'; textarea.setAttribute('aria-describedby', 'chat-help chat-count');
  const help = el('p', 'field-help', 'Press Enter to send. Use Shift+Enter for a new line.'); help.id = 'chat-help'; const row = el('div', 'chat-actions'); const count = el('span', 'muted', `0 / ${MAX_MESSAGE}`); count.id = 'chat-count'; const send = el('button', 'button button-primary', 'Send'); send.type = 'submit'; send.disabled = true; row.append(count, send); form.append(label, textarea, help, row); card.append(feed, form); root.append(card);
  textarea.addEventListener('input', () => { count.textContent = `${textarea.value.length} / ${MAX_MESSAGE}`; });
  textarea.addEventListener('keydown', (event) => { if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); form.requestSubmit(); } });
  form.addEventListener('submit', async (event) => {
    event.preventDefault(); const text = textarea.value.trim(); if (!text || busy || send.disabled) return;
    busy = true; send.disabled = true; textarea.disabled = true; messages.push({ role: 'user', text }); paintMessages(feed); const typing = typingBubble(); feed.append(typing); feed.scrollTop = feed.scrollHeight;
    try {
      const model = document.querySelector('#chat-model').value; const reply = await sendChat(text, model, getSessionId()); messages.push(reply); paintMessages(feed); watchApprovals(feed); feed.scrollTop = feed.scrollHeight; textarea.value = ''; count.textContent = `0 / ${MAX_MESSAGE}`;
    } catch (error) { typing.remove(); toast(error.message || 'The message could not be sent.', 'error'); }
    finally { busy = false; send.disabled = false; textarea.disabled = false; textarea.focus(); }
  });
  const modelLabel = el('label', 'model-select-label', 'Model'); modelLabel.htmlFor = 'chat-model'; const select = el('select', 'model-select'); select.id = 'chat-model'; select.append(new Option('llama3', 'llama3')); const selectRow = el('div', 'model-row'); selectRow.append(modelLabel, select); card.insertBefore(selectRow, feed);
  try {
    const result = await getOllamaStatus();
    const model = Array.isArray(result.models) ? result.models.find((item) => item.status === 'ONLINE') || result.models[0] : null;
    const ready = Boolean(result.online && model);
    status.className = `model-status ${ready ? 'status-ready' : 'status-offline'}`;
    status.textContent = ready ? `Model ready — ${model.label || model.id} is available on this computer.` : 'Model not available — the local model service is not ready.';
    if (model) { clear(select); select.append(new Option(model.label || model.id, model.id)); if (Array.isArray(result.models)) result.models.filter((item) => item.id !== model.id).forEach((item) => select.append(new Option(item.label || item.id, item.id))); }
    send.disabled = !ready;
  } catch (error) { status.className = 'model-status status-offline'; status.textContent = 'Model not available — ' + (error.message || 'the status could not be checked.'); send.disabled = true; }
}
