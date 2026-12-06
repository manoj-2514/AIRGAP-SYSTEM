import { getTools, setToolPermission, executeTool, getApprovals } from '../api.js';
import { el, toast } from '../ui.js';
import { text, state, safeError, labeled, button, badge, validText, canOperate } from './shared.js';

const levels=['DISABLED','BLOCKED','READ','WRITE','EXECUTE','RESTRICTED'];
const rank={DISABLED:0,BLOCKED:0,READ:1,WRITE:2,EXECUTE:3,RESTRICTED:4};
// Kept only in this page module's memory. Navigating to Approvals and back
// rebuilds the DOM, but should not erase a tool input or its approval result.
const lastRuns = new Map();

function showRun(output, run, approval) {
  if (run.status === 'running') { state(output, 'Running…'); return; }
  if (run.approvalId) {
    if (!approval) {
      output.replaceChildren(el('p','',`Waiting for approval ${text(run.approvalId)}.`), el('p','muted','Open Approvals to review this request.'));
      return;
    }
    if (approval.status === 'PENDING') {
      output.replaceChildren(el('p','',`Waiting for approval ${text(approval.id)}.`), el('p','muted','The tool has not run yet.'));
      return;
    }
    if (approval.status === 'APPROVED') {
      output.replaceChildren(el('p','',`Approved · ${text(approval.id)}`), el('p','', 'Execution result'), el('pre','tool-output',text(approval.result || 'Approved. The result has not been saved yet.')));
      return;
    }
    output.replaceChildren(el('p','',`Not run · ${text(approval.id)} was ${text(approval.status || 'DENIED').toLowerCase()}.`), el('p','muted',approval.note ? text(approval.note) : 'The tool did not run.'));
    return;
  }
  if (run.response) {
    const r=run.response;
    output.replaceChildren(el('p','',`Decision: ${text(r.decision)} · Time: ${text(r.ms)} ms`),el('pre','tool-output',text(r.output)),el('p','muted',`Policies: ${Array.isArray(r.policies)?r.policies.join(', '):text(r.policies)}`));
    return;
  }
  output.replaceChildren();
}

export async function loadTools(root, mode='permissions') {
  const area=el('div','tool-grid'); root.append(area); state(area,'Loading local tools…');
  try {
    const list=await getTools();
    let approvals=[];
    if (mode==='execute' && [...lastRuns.values()].some(run=>run.approvalId)) {
      try { approvals=await getApprovals(); } catch { /* Keep the input; show a useful fallback below. */ }
    }
    area.replaceChildren();
    if(!list?.length){state(area,'No tools are available.');return;}
    list.forEach(tool=>{
      const c=el('article','tool-card');
      c.append(el('div','tool-card-top'),el('h2','',text(tool.name)),el('p','muted',text(tool.description||tool.blurb)),el('p','',`Risk: ${text(tool.risk)} · Current access: ${text(tool.level)}`));
      const top=c.querySelector('.tool-card-top'); top.append(badge(tool.risk,tool.risk==='CRITICAL'?'badge-danger':''));
      if(mode==='permissions'){
        const select=el('select','filter-select'); select.setAttribute('aria-label',`Permission for ${text(tool.name)}`); (tool.airGapLocked?['BLOCKED','DISABLED']:levels).forEach(v=>select.add(new Option(v,v))); select.value=tool.level;
        const save=button('Save permission',async()=>{const next=select.value;if(rank[next]>rank[tool.level]&&!window.confirm(`Raise ${text(tool.name)} access from ${text(tool.level)} to ${text(next)}?`)){select.value=tool.level;return;}save.disabled=true;try{await setToolPermission(tool.id,next);toast('Tool permission updated.');await rerenderTools(root,mode);}catch(e){toast(e.message,'error');save.disabled=false;}});
        c.append(labeled('Permission level',select),save);
      } else {
        const remembered=lastRuns.get(tool.id);
        const form=el('form','stack-form'); const input=el('textarea','chat-input'); input.required=true; input.maxLength=2000; input.rows=2; input.value=remembered?.input||''; input.setAttribute('aria-label',`Input for ${text(tool.name)}`);
        const run=el('button','button button-primary','Run tool'); run.type='submit'; run.disabled=!canOperate();
        const output=el('div','result-area'); form.append(labeled('Input (up to 2,000 characters)',input),run);
        if(!canOperate()) c.append(el('p','muted','Your viewer role can inspect tools but cannot run them.'));
        if(remembered){const approval=approvals.find(item=>item.id===remembered.approvalId);showRun(output,remembered,approval);}
        form.addEventListener('submit',async e=>{
          e.preventDefault(); if(!validText(input.value,2000)){toast('Enter input of 1–2,000 characters.','error');return;}
          const runState={input:input.value,status:'running'}; lastRuns.set(tool.id,runState); run.disabled=true; state(output,'Running…');
          try {
            const r=await executeTool(tool.id,input.value); runState.status='done'; runState.response=r; runState.approvalId=r.approvalId||null;
            showRun(output,runState,null);
            if(r.approvalId){const a=el('a','button button-secondary','Review approval');a.href='#/approvals';output.append(a);}
          } catch(err) { runState.status='error'; output.replaceChildren(); safeError(output,err); }
          finally { run.disabled=false; }
        });
        c.append(form,output);
      }
      area.append(c);
    });
  } catch(e) { safeError(area,e); }
}
async function rerenderTools(root,mode){root.querySelector('.tool-grid')?.remove();await loadTools(root,mode);}
