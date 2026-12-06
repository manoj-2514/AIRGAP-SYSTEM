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

function appendInline(parent, text) {
  const expression = /\*\*([\s\S]+?)\*\*|`([^`]+)`|(\[\d{1,2}\])/g;
  let start = 0; let match;
  const appendPlain = (value) => {
    const cleaned = value.replace(/\*/g, '').replace(/(^|\s)#{1,6}(?=\S|\s|$)/g, '$1');
    if (cleaned) parent.append(document.createTextNode(cleaned));
  };
  while ((match = expression.exec(text)) !== null) {
    if (match.index > start) appendPlain(text.slice(start, match.index));
    if (match[1] !== undefined) { const strong = el('strong'); appendInline(strong, match[1]); parent.append(strong); }
    else if (match[2] !== undefined) parent.append(el('code', 'chat-inline-code', match[2]));
    else { const marker = el('sup', 'chat-citation', match[3]); marker.setAttribute('aria-label', `Source citation ${match[3]}`); parent.append(marker); }
    start = expression.lastIndex;
  }
  if (start < text.length) appendPlain(text.slice(start));
}

function renderFormattedText(parent, text) {
  const lines = String(text || '').replace(/\r\n?/g, '\n').split('\n');
  let i = 0;
  const listMatch = (line) => line.match(/^(\s*)(?:(\d+)\.|[-*])\s+(.+)$/);
  const isBlockStart = (line) => /^\s*```/.test(line) || /^\s*###\s+/.test(line) || Boolean(listMatch(line));
  while (i < lines.length) {
    if (!lines[i].trim()) { i += 1; continue; }
    if (/^\s*```/.test(lines[i])) {
      i += 1; const codeLines = [];
      while (i < lines.length && !/^\s*```/.test(lines[i])) codeLines.push(lines[i++]);
      if (i < lines.length) i += 1;
      const pre = el('pre', 'chat-code-block'); pre.append(el('code', '', codeLines.join('\n'))); parent.append(pre); continue;
    }
    const heading = lines[i].match(/^\s*###\s+(.+)$/);
    if (heading) { const h = el('h4', 'chat-answer-heading'); appendInline(h, heading[1]); parent.append(h); i += 1; continue; }
    const firstList = listMatch(lines[i]);
    if (firstList) {
      const baseIndent = firstList[1].length;
      const ordered = Boolean(firstList[2]); const list = el(ordered ? 'ol' : 'ul', 'chat-answer-list');
      if (ordered) { list.type = '1'; list.start = 1; }
      while (i < lines.length) {
        const current = listMatch(lines[i]);
        if (!current || current[1].length !== baseIndent || Boolean(current[2]) !== ordered) break;
        const item = el('li'); appendInline(item, current[3].replace(/^\d+\.\s+/, '')); list.append(item); i += 1;
        const nestedRows = [];
        while (i < lines.length) {
          const nested = listMatch(lines[i]);
          if (!nested || nested[1].length <= baseIndent) break;
          nestedRows.push(nested); i += 1;
        }
        if (nestedRows.length) {
          const nestedOrdered = Boolean(nestedRows[0][2]); const nestedList = el(nestedOrdered ? 'ol' : 'ul', 'chat-answer-list chat-answer-list-nested');
          if (nestedOrdered) { nestedList.type = '1'; nestedList.start = 1; }
          nestedRows.forEach((nested) => { const child = el('li'); appendInline(child, nested[3].replace(/^\d+\.\s+/, '')); nestedList.append(child); }); item.append(nestedList);
        }
      }
      parent.append(list); continue;
    }
    const paragraphLines = [];
    while (i < lines.length && lines[i].trim() && !isBlockStart(lines[i])) paragraphLines.push(lines[i++]);
    if (paragraphLines.length) { const paragraph = el('p', 'chat-answer-paragraph'); appendInline(paragraph, paragraphLines.join(' ')); parent.append(paragraph); }
  }
}

function visibleAnswerText(message) {
  let text = String(message.text || '');
  const note = String(message.meta?.notFromDocuments || '');
  if (note) text = text.replace(note, '');
  text = text.replace(/^Source:\s.*$/gm, '').trim();
  if (message.meta?.command === 'rag search' && Array.isArray(message.meta.sources)) {
    const snippets = message.meta.sources.map((source) => source.snippet).filter(Boolean);
    if (snippets.length) text = snippets.join('\n\n');
  }
  return text;
}

function renderSources(parent, sources, command) {
  const visible = command === 'rag ask' ? sources.filter((source) => source.cited) : sources;
  if (!visible.length) return;
  parent.append(el('hr', 'chat-source-divider'));
  const section = el('section', 'chat-sources'); section.append(el('h4', '', 'Sources'));
  visible.forEach((source, index) => {
    const number = Number.isInteger(source.n) && source.n > 0 ? source.n : index + 1;
    const row = el('p', 'chat-source-line'); row.append(el('sup', 'chat-citation', `[${number}]`), el('span', '', `${source.doc || 'Document'} · ${source.locator || `Page ${source.page ?? 'unknown'}`}`), el('span', 'classification-chip', source.classification || 'Classification unavailable'));
    section.append(row);
  });
  parent.append(section);
}

function renderMessage(message, feed) {
  const isUser = message.role === 'user'; const row = el('article', `chat-message ${isUser ? 'chat-user' : 'chat-assistant'}`);
  row.append(el('span', 'chat-role', isUser ? 'You' : 'Assistant'));
  const bubble = el('div', `chat-bubble ${isUser ? 'bubble-user' : 'bubble-assistant'}`);
  if (!isUser && message.meta?.approvalStatus === 'RESUMING') {
    bubble.append(el('div', 'chat-decision decision-review', 'Approval granted'));
    bubble.append(el('p', 'chat-message-text', 'Approved - running your question again…'));
    row.append(bubble); return row;
  }
  if (!isUser && message._needsApprovalAgain) {
    bubble.append(el('div', 'chat-decision decision-review', 'Needs approval again'));
    bubble.append(el('p', 'chat-message-text', 'The question is paused again. Run it again only after reviewing the new approval.'));
    const button = el('button', 'button button-secondary', 'Run again'); button.type = 'button';
    button.addEventListener('click', () => runAgain(message, feed, button));
    bubble.append(button); row.append(bubble); return row;
  }
  if (!isUser && message.meta?.approvalStatus) {
    const status = message.meta.approvalStatus;
    const approved = status === 'APPROVED' || status === 'TOOL_APPROVED';
    const label = status === 'TOOL_APPROVED' ? (message.meta.approvedBy ? `Approved by ${message.meta.approvedBy}` : 'Approved by operator') : approved ? 'Operator approved' : status === 'EXPIRED' ? 'Approval expired' : 'Request denied';
    const fallback = approved ? 'Approval completed without a returned result.' : status === 'EXPIRED' ? 'The request expired before it was approved.' : 'The operator denied this request.';
    bubble.append(el('div', `chat-decision ${approved ? 'decision-review' : 'decision-block'}`, label));
    const body = el('p', 'chat-message-text'); body.textContent = message.text || fallback; bubble.append(body);
    row.append(bubble); return row;
  }
  if (!isUser && message.meta?.decision === 'REQUIRE_APPROVAL' && approvalIds(message).length && !message.meta?.partialAnswer) {
    const notice = el('div', 'chat-decision decision-review'); notice.append(el('b', '', 'Needs operator review')); bubble.append(notice);
    const documents = Array.isArray(message.meta.withheldDocuments) ? message.meta.withheldDocuments : [];
    const action = documents.length ? `Waiting for approval to read: ${documents.join(', ')}.`
      : `Waiting for approval before ${message.meta.pendingAction || 'continuing with this request'}.`;
    bubble.append(el('p', 'chat-message-text', action));
    row.append(bubble); return row;
  }
  const body = el('div', 'chat-message-text');
  const generalKnowledgeNote = !isUser ? String(message.meta?.notFromDocuments || '') : '';
  const visibleText = visibleAnswerText(message);
  if (isUser) body.textContent = visibleText;
  else renderFormattedText(body, visibleText);
  bubble.append(body);
  if (!isUser && Array.isArray(message.meta?.sources)) renderSources(bubble, message.meta.sources, message.meta.command);
  if (generalKnowledgeNote) bubble.append(el('p', 'chat-source-note', generalKnowledgeNote));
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
    details.append(summary, content); bubble.append(details);
  }
  row.append(bubble); return row;
}

async function runAgain(message, feed, button) {
  if (busy || !message._originalText) return;
  busy = true; button.disabled = true;
  try {
    const model = document.querySelector('#chat-model')?.value;
    const resumed = await sendChat(message._originalText, model, getSessionId());
    const originalText = message._originalText;
    Object.assign(message, resumed);
    message._originalText = originalText;
    message._autoResendUsed = true;
    if (message.meta?.decision === 'REQUIRE_APPROVAL' && approvalIds(message).length) {
      message._needsApprovalAgain = true;
    } else {
      message._needsApprovalAgain = false;
    }
    paintMessages(feed); watchApprovals(feed);
  } catch (error) {
    toast(error.message || 'The question could not be run again.', 'error');
    button.disabled = false;
  } finally { busy = false; }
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
        const ids = approvalIds(message);
        const linked = ids.map((id) => records.find((record) => record.id === id));
        if (linked.some((record) => !record) || linked.some((record) => record.status === 'PENDING')) continue;
        const denied = linked.some((record) => record.status === 'DENIED');
        const expired = linked.some((record) => record.status === 'EXPIRED');
        if (denied || expired || linked.every((record) => record.status === 'APPROVED')) {
          if (denied || expired) {
            message._needsApprovalAgain = false;
            message.meta.approvalStatus = expired ? 'EXPIRED' : 'DENIED';
            message.text = expired ? 'The approval expired. The question was not run again.' : 'The operator denied this request. The question was not run again.';
          } else if (linked.every((record) => record.status === 'APPROVED') && linked.every((record) => record.kind === 'tool')) {
            const missingResult = linked.some((record) => !record.result);
            message._approvalWaitStartedAt ||= Date.now();
            if (missingResult && Date.now() - message._approvalWaitStartedAt < 10_000) continue;
            message._needsApprovalAgain = false;
            const operator = linked.map((record) => record.resolvedBy).filter(Boolean)[0] || 'operator';
            message.meta.approvalStatus = 'TOOL_APPROVED';
            message.meta.approvedBy = operator;
            message.text = linked.map((record) => record.result).filter(Boolean).join('\n') || 'Approved. See the Human Approval page for the result.';
          } else if (linked.every((record) => record.status === 'APPROVED') && linked.every((record) => record.kind === 'rag_read') && !message._autoResendUsed) {
            const originalText = message._originalText;
            if (originalText) {
              message._autoResendUsed = true;
              message.meta.approvalStatus = 'RESUMING';
              message.text = 'Approved - running your question again…';
              paintMessages(feed);
              try {
                const model = document.querySelector('#chat-model')?.value;
                const resumed = await sendChat(originalText, model, getSessionId());
                Object.assign(message, resumed);
                message._originalText = originalText;
                message._autoResendUsed = true;
                if (message.meta?.decision === 'REQUIRE_APPROVAL' && approvalIds(message).length) {
                  message._needsApprovalAgain = true;
                } else {
                  message._needsApprovalAgain = false;
                }
              } catch {
                message.meta.approvalStatus = 'APPROVED';
                message.text = 'Access was approved, but the question could not be completed. Please try again.';
                toast('Access was approved, but the question could not be completed. Please try again.', 'error');
              }
            }
          } else if (linked.every((record) => record.status === 'APPROVED') && linked.every((record) => record.kind === 'rag_read') && message._autoResendUsed) {
            message._needsApprovalAgain = true;
            message.meta.approvalStatus = 'NEEDS_APPROVAL_AGAIN';
            message.text = 'Approval is complete. Run the question again when ready.';
          } else if (linked.every((record) => record.status === 'APPROVED')) {
            message._needsApprovalAgain = false;
            message.meta.approvalStatus = 'APPROVED';
            message.text = linked.map((record) => record.result).filter(Boolean).join('\n') || 'Approved. See the Human Approval page for the result.';
          }
        }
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
  const row = el('article', 'chat-message chat-assistant typing-row'); row.append(el('span', 'chat-role', 'Assistant'));
  const bubble = el('div', 'chat-bubble bubble-assistant typing-bubble');
  const label = el('span', 'chat-message-text'); const started = Date.now();
  const update = () => { const seconds = Math.floor((Date.now() - started) / 1000); label.textContent = `Thinking... a local model on CPU can take up to a minute (${seconds} seconds)`; };
  update(); const timer = window.setInterval(update, 1000);
  const dots = el('span', 'typing-dots'); dots.setAttribute('aria-label', 'Waiting for the assistant'); for (let i = 0; i < 3; i += 1) dots.append(el('i', ''));
  bubble.append(label, dots); row.append(bubble); return { row, stop: () => window.clearInterval(timer) };
}

function paintMessages(feed) { clear(feed); if (!messages.length) feed.append(stateCard('Ask a question to get started', 'Your request is sent to the local assistant. Type a slash command such as /rag list to use document tools.', 'empty')); messages.forEach((message) => feed.append(renderMessage(message, feed))); }

export async function renderChat(root) {
  busy = false;
  const header = el('header', 'page-heading'); const eyebrow = el('p', 'eyebrow', 'ASK YOUR LOCAL ASSISTANT'); const h1 = el('h1', '', 'AI Chat'); h1.append(tooltip('Local model', 'The assistant uses a model provided by the local Ollama service.')); header.append(eyebrow, h1, el('p', 'muted', 'Ask a question or enter a calculation. Arithmetic requests use Calculator and follow its permission setting; slash commands search documents.')); root.append(header);
  const status = el('div', 'model-status status-loading', 'Checking local model…'); status.setAttribute('role', 'status'); root.append(status);
  const card = el('section', 'chat-card'); const feed = el('div', 'chat-feed'); feed.setAttribute('role', 'log'); feed.setAttribute('aria-label', 'Conversation'); feed.setAttribute('aria-live', 'polite'); paintMessages(feed); watchApprovals(feed);
  const form = el('form', 'chat-form'); const label = el('label', 'chat-label', 'Your message'); label.htmlFor = 'chat-input'; const textarea = el('textarea', 'chat-input'); textarea.id = 'chat-input'; textarea.name = 'message'; textarea.maxLength = MAX_MESSAGE; textarea.rows = 3; textarea.placeholder = 'Type your message, or / for a document command…'; textarea.setAttribute('aria-describedby', 'chat-help chat-count');
  const help = el('p', 'field-help', 'Press Enter to send. Use Shift+Enter for a new line.'); help.id = 'chat-help'; const row = el('div', 'chat-actions'); const count = el('span', 'muted', `0 / ${MAX_MESSAGE}`); count.id = 'chat-count'; const send = el('button', 'button button-primary', 'Send'); send.type = 'submit'; send.disabled = true; row.append(count, send); form.append(label, textarea, help, row); card.append(feed, form); root.append(card);
  textarea.addEventListener('input', () => { count.textContent = `${textarea.value.length} / ${MAX_MESSAGE}`; });
  textarea.addEventListener('keydown', (event) => { if (event.key === 'Enter' && !event.shiftKey) { event.preventDefault(); form.requestSubmit(); } });
  form.addEventListener('submit', async (event) => {
    event.preventDefault(); const text = textarea.value.trim(); if (!text || busy || send.disabled) return;
    busy = true; send.disabled = true; textarea.disabled = true; messages.push({ role: 'user', text }); paintMessages(feed); const thinking = typingBubble(); feed.append(thinking.row); feed.scrollTop = feed.scrollHeight;
    try {
      const model = document.querySelector('#chat-model').value; const reply = await sendChat(text, model, getSessionId()); reply._originalText = text; reply._autoResendUsed = false; messages.push(reply); paintMessages(feed); watchApprovals(feed); feed.scrollTop = feed.scrollHeight; textarea.value = ''; count.textContent = `0 / ${MAX_MESSAGE}`;
    } catch (error) { thinking.row.remove(); toast(error.message || 'The message could not be sent.', 'error'); }
    finally { thinking.stop(); busy = false; send.disabled = false; textarea.disabled = false; textarea.focus(); }
  });
  const modelLabel = el('label', 'model-select-label', 'Model'); modelLabel.htmlFor = 'chat-model'; const select = el('select', 'model-select'); select.id = 'chat-model'; select.append(new Option('llama3', 'llama3')); const selectRow = el('div', 'model-row'); selectRow.append(modelLabel, select); card.insertBefore(selectRow, feed);
  try {
    const result = await getOllamaStatus();
    const installedChatModels = Array.isArray(result.chatModels) ? result.chatModels : (Array.isArray(result.models) ? result.models.filter((item) => !String(item.id || item.name || '').toLowerCase().includes('embed')) : []);
    const model = installedChatModels.find((item) => item.id === result.selectedChatModel) || installedChatModels[0] || null;
    const ready = Boolean(result.online && model);
    status.className = `model-status ${ready ? 'status-ready' : 'status-offline'}`;
    const modelName = model ? (model.label || model.id) : '';
    status.textContent = ready ? (result.configuredDefaultAvailable === false
      ? `Configured default unavailable; using ${modelName}.`
      : `Model ready — ${modelName} is available on this computer.`) : 'Model not available — no local chat model is installed.';
    if (model) { clear(select); installedChatModels.forEach((item) => select.append(new Option(item.label || item.id, item.id))); select.value = model.id; }
    send.disabled = !ready;
  } catch (error) { status.className = 'model-status status-offline'; status.textContent = 'Model not available — ' + (error.message || 'the status could not be checked.'); send.disabled = true; }
}
