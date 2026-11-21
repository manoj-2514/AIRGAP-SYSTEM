import { getThreats, analyzePrompt } from '../api.js';
import { USE_MOCKS } from '../config.js';
import { el, toast } from '../ui.js';
import { text, shell, card, state, safeError, labeled, button, badge, validText, canOperate } from './phase3-shared.js';

export async function renderPromptInjection(host) {
  const root = shell('Prompt Injection', 'Review suspicious instructions and check a message before using it.', 'Prompt injection is text that tries to make an AI ignore its safety instructions.'); host.append(root);
  if (USE_MOCKS) root.append(el('p','demo-note','Demo heuristic only — this sample classifier is not the real security scanner.'));
  const test = card('Test a message'); const form = el('form','stack-form'); const input = el('textarea','chat-input'); input.maxLength=4000; input.required=true; input.rows=4; input.setAttribute('aria-label','Message to check');
  const result = el('div','result-area'); const submit = el('button','button button-primary','Check message'); submit.type='submit'; submit.disabled=!canOperate(); form.append(labeled('Message (up to 4,000 characters)',input),submit); if(!canOperate()) test.append(el('p','muted','Your viewer role can review existing checks but cannot submit a new one.')); test.append(form,result); root.append(test);
  form.addEventListener('submit', async e => { e.preventDefault(); const value=input.value; if (!validText(value,4000)) { toast('Enter a message of 1–4,000 characters.','error'); return; } submit.disabled=true; state(result,'Checking…'); try { const r=await analyzePrompt(value); result.replaceChildren(); result.append(badge(r.decision || r.verdict || 'Checked', 'badge-warning'), el('p','',text(r.reason || r.detail || 'No explanation was returned.')), el('p','muted',`Risk score: ${text(r.risk)}. Classification: ${text(r.classification)}.`)); } catch(err) { safeError(result,err); } finally { submit.disabled=false; } });
  const threats = card('Recent examples'); const rows=el('div','stack-list'); threats.append(rows); root.append(threats); state(rows,'Loading examples…');
  try { const items=await getThreats(); rows.replaceChildren(); if (!items?.length) { state(rows,'No suspicious messages are recorded.'); return; }
    items.forEach(x => { const d=el('details','phase-detail'); const summary=el('summary','',`${text(x.category)} · ${text(x.status)} · risk ${text(x.risk)}`); d.append(summary); const body=el('div','detail-body'); [['Input',x.input],['Reason',x.reason],['Risk score',x.risk],['Timeline',(x.timeline||[]).map(t=>`${text(t.step)}: ${text(t.detail)}`).join('\n')]].forEach(([k,v])=>{body.append(el('b','',k),el('p','',text(v)));}); d.append(body); rows.append(d); });
  } catch(e) { safeError(rows,e); }
}

