import { runTaintScenario } from '../api.js';
import { el } from '../ui.js';
import { text, shell, card, state, safeError, button, canOperate } from './phase3-shared.js';

export function renderTaint(host) {
  const root=shell('Data Taint','Labels follow information as the assistant uses it. This helps prevent sensitive content from reaching an unsafe action.','A taint label tracks where information came from and how sensitive it is.');
  root.append(el('p','muted','For example, confidential text stays marked confidential after it is combined with a user request or retrieved passage. A policy can then stop an unsafe transfer.'));
  const panel=card('Try a safe example'); const run=button('Run example',async()=>{run.disabled=true;state(out,'Running the local demo…');try{const r=await runTaintScenario();out.replaceChildren();[['Blocked',r.blocked],['Policies',Array.isArray(r.policies)?r.policies.join(', '):r.policies],['Detail',r.detail],['Taint classification',r.taintClassification]].forEach(([k,v])=>{out.append(el('b','',k),el('p','',typeof v==='boolean'?(v?'Yes':'No'):text(v)));});}catch(e){safeError(out,e);}finally{run.disabled=false;}}); run.disabled=!canOperate(); const out=el('div','result-area'); panel.append(run,out);root.append(panel);return root;
}

